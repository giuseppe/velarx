// SPDX-License-Identifier: Apache-2.0
//! A plugin of NRI written on our own transport, for the tests: it answers
//! what it is told to, records what it is asked, and connects to an
//! adaptation over an in-memory trunk.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use prost::Message;
use velarx_cri::nri::adaptation::{Eviction, RegisterError};
use velarx_cri::nri::{Adaptation, Host, Plugin, Snapshot};
use velarx_nri_core::{Update, Updates};
use velarx_nri_proto as p;
use velarx_nri_proto::services::{PLUGIN, RUNTIME};
use velarx_ttrpc::{
    serve, Answer, BoxFuture, Call, CallError, Client, Code, Handler, Mux, Status, PLUGIN_CONN,
    RUNTIME_CONN,
};

type Reply = Box<dyn Fn(&[u8]) -> Answer + Send + Sync>;

/// What the plugin is told to do.
pub struct MockPlugin {
    /// The mask of the events it subscribes to.
    pub events: i32,
    pub fail_request: bool,
    pub keep_connected: bool,
    calls: Mutex<Vec<(String, Vec<u8>)>>,
    replies: Mutex<HashMap<String, Reply>>,
    delays: Mutex<HashMap<String, Duration>>,
    /// The `config` of `Configure`.
    pub config: Mutex<String>,
}

impl MockPlugin {
    pub fn new(events: &[p::Event]) -> MockPlugin {
        MockPlugin {
            events: events.iter().filter_map(|e| e.mask_bit()).sum(),
            fail_request: false,
            keep_connected: false,
            calls: Mutex::default(),
            replies: Mutex::default(),
            delays: Mutex::default(),
            config: Mutex::default(),
        }
    }

    /// Answer `method` with `f` of the request.
    pub fn on(&self, method: &str, f: impl Fn(&[u8]) -> Answer + Send + Sync + 'static) {
        self.replies
            .lock()
            .unwrap()
            .insert(method.into(), Box::new(f));
    }

    /// Answer `method` with the error `code`.
    pub fn fail(&self, method: &str, code: Code, message: &str) {
        let message = message.to_string();
        self.on(method, move |_| Err(Status::new(code, message.clone())));
    }

    /// Wait this long before answering `method`.
    pub fn delay(&self, method: &str, d: Duration) {
        self.delays.lock().unwrap().insert(method.into(), d);
    }

    /// The methods that were called, in order.
    pub fn methods(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.0.clone())
            .collect()
    }

    /// The calls, in order: the method and the bytes of the request.
    pub fn calls_raw(&self) -> Vec<(String, Vec<u8>)> {
        self.calls.lock().unwrap().clone()
    }

    /// The requests of `method`, decoded.
    pub fn requests<T: Message + Default>(&self, method: &str) -> Vec<T> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.0 == method)
            .map(|c| T::decode(c.1.as_slice()).unwrap())
            .collect()
    }

    fn default_answer(&self, method: &str, payload: &[u8]) -> Answer {
        match method {
            "Configure" => {
                let r = p::ConfigureRequest::decode(payload).unwrap();
                *self.config.lock().unwrap() = r.config;
                Ok(p::ConfigureResponse {
                    events: self.events,
                    failure_policy: Some(p::FailurePolicy {
                        fail_request: self.fail_request,
                        keep_connected: self.keep_connected,
                    }),
                }
                .encode_to_vec())
            }
            "Synchronize" => {
                let r = p::SynchronizeRequest::decode(payload).unwrap();
                Ok(p::SynchronizeResponse {
                    update: vec![],
                    more: r.more,
                }
                .encode_to_vec())
            }
            "CreateContainer" => Ok(p::CreateContainerResponse::default().encode_to_vec()),
            "ValidateContainerAdjustment" => {
                Ok(p::ValidateContainerAdjustmentResponse::default().encode_to_vec())
            }
            _ => Ok(Vec::new()),
        }
    }
}

pub struct Served(Arc<MockPlugin>);

/// The service of `mock`, to serve on the connection of the calls to the plugin.
pub fn served(mock: &Arc<MockPlugin>) -> Served {
    Served(mock.clone())
}

impl Handler for Served {
    fn call(&self, call: Call) -> BoxFuture<'_, Answer> {
        Box::pin(async move {
            assert_eq!(call.service, PLUGIN);
            self.0
                .calls
                .lock()
                .unwrap()
                .push((call.method.clone(), call.payload.clone()));
            let delay = self.0.delays.lock().unwrap().get(&call.method).copied();
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            let replies = self.0.replies.lock().unwrap();
            match replies.get(&call.method) {
                Some(f) => f(&call.payload),
                None => self.0.default_answer(&call.method, &call.payload),
            }
        })
    }
}

/// The plugin's end of a connection.
pub struct Connected {
    /// The calls the plugin makes to the runtime.
    pub runtime: Client,
    pub mux: Mux,
    /// How its `RegisterPlugin` ended.
    pub registered: Result<(), CallError>,
}

impl Connected {
    /// The plugin's connection ends.
    pub fn close(&self) {
        self.mux.close();
    }
}

/// Connect `mock` to `adaptation` as plugin `idx-name`.
pub async fn connect(
    adaptation: &Adaptation,
    mock: &Arc<MockPlugin>,
    idx: &str,
    name: &str,
) -> (Result<Arc<Plugin>, RegisterError>, Connected) {
    let (ours, theirs) = tokio::io::duplex(1 << 22);
    let mux = Mux::new(theirs);
    tokio::spawn(serve(
        mux.open(PLUGIN_CONN).unwrap(),
        Arc::new(Served(mock.clone())),
    ));
    let runtime = Client::new(mux.open(RUNTIME_CONN).unwrap());
    let register = async {
        runtime
            .call::<_, p::Empty>(
                RUNTIME,
                "RegisterPlugin",
                &p::RegisterPluginRequest {
                    plugin_name: name.into(),
                    plugin_idx: idx.into(),
                    nri_version: "0.12.5".into(),
                },
                None,
            )
            .await
            .map(|_| ())
    };
    let (registered, plugin) = tokio::join!(register, adaptation.connect(ours, None));
    (
        plugin,
        Connected {
            runtime,
            mux,
            registered,
        },
    )
}

/// What a plugin asked of the host: its id, the updates, the evictions.
pub type Asked = (String, Vec<Update>, Vec<Eviction>);

/// The state the adaptation shows plugins, and what the plugins asked.
#[derive(Default)]
pub struct TestHost {
    pub snapshot: Mutex<Snapshot>,
    /// (plugin, updates, evictions) the plugins asked.
    pub asked: Mutex<Vec<Asked>>,
    /// The updates `update` says failed.
    pub failed: Mutex<Vec<Update>>,
    /// `snapshot` waits this long.
    pub slow: Mutex<Option<Duration>>,
}

impl Host for TestHost {
    fn snapshot(&self) -> BoxFuture<'_, Result<Snapshot, String>> {
        Box::pin(async move {
            let slow = *self.slow.lock().unwrap();
            if let Some(d) = slow {
                tokio::time::sleep(d).await;
            }
            Ok(self.snapshot.lock().unwrap().clone())
        })
    }

    fn update(
        &self,
        plugin: &str,
        updates: Updates,
        evictions: Vec<Eviction>,
    ) -> BoxFuture<'_, Vec<Update>> {
        let plugin = plugin.to_string();
        Box::pin(async move {
            self.asked
                .lock()
                .unwrap()
                .push((plugin, updates.updates(), evictions));
            self.failed.lock().unwrap().clone()
        })
    }
}

/// A CRI on a mock engine with NRI on, and its adaptation.
pub fn cri_with_nri() -> (
    Arc<super::mock::Mock>,
    Arc<velarx_cri::service::Cri<super::mock::Mock>>,
    Adaptation,
) {
    let mock = Arc::new(super::mock::Mock::default());
    let adaptation = Adaptation::new(
        velarx_cri::nri::Config {
            plugin_config_dir: "/nonexistent".into(),
            ..Default::default()
        },
        Arc::new(velarx_cri::nri::host::EngineHost {
            engine: mock.clone(),
        }),
    );
    let cri = velarx_cri::service::Cri::new(
        mock.clone(),
        Arc::new(velarx_cri::stream::Sessions::default()),
        "127.0.0.1:1".into(),
    )
    .with_settings(crate::mock::settings())
    .with_nri(adaptation.clone());
    (mock, Arc::new(cri), adaptation)
}
