// SPDX-License-Identifier: Apache-2.0
//! The `Probe` of the list of fetchers.

use super::*;

/// The scope of the registry fetcher is opened by the first call that
/// reaches it: a pull that the peers answer never opens it.
#[tokio::test(flavor = "multi_thread")]
async fn the_registry_scope_is_opened_when_a_call_reaches_it() {
    let peers = local(&[0, 1], false);
    let (opened, registry) = opens(0, &[2]);
    let staged = pull(&[("peers", &peers)], &registry).await;
    staged.probe_all(&[0, 1], false, Parts::All).await.unwrap();
    staged.forget(&format!("sha256:{:064x}", 0)).await;
    assert_eq!(opened.load(Ordering::SeqCst), 0, "the peers had both");
    staged.probe_all(&[1, 2], false, Parts::All).await.unwrap();
    staged.probe_all(&[2], false, Parts::All).await.unwrap();
    assert_eq!(opened.load(Ordering::SeqCst), 1, "opened once");
}

/// A registry scope that failed to open is no scope: the call it failed
/// leaves the registry fetcher out, the next call opens it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_registry_scope_that_failed_to_open_is_opened_again() {
    let (opened, registry) = opens(1, &[2]);
    let staged = pull(&[], &registry).await;
    let toc = |r: Vec<(Probed, _)>| r.into_iter().map(|(p, _)| p.toc).collect::<Vec<_>>();
    let first = staged.probe_all(&[2], false, Parts::All).await.unwrap();
    assert_eq!(toc(first), [TocSource::None]);
    let again = staged.probe_all(&[2], false, Parts::All).await.unwrap();
    assert_eq!(toc(again), [TocSource::Unpack]);
    assert_eq!(opened.load(Ordering::SeqCst), 2);
}

/// The engine walks its list: each layer is answered once, by the first
/// fetcher that has it; what nobody has is `none`, `unreachable`.
#[tokio::test(flavor = "multi_thread")]
async fn a_layer_is_asked_of_the_next_fetcher_until_one_has_it() {
    let peers = local(&[0], false);
    let cache = local(&[1], false);
    let registry = local(&[1, 2], false);
    let staged = pull(&[("peers", &peers), ("cache", &cache)], &registry).await;
    assert_eq!(staged.sources(), ["peers", "cache", "registry"]);
    let mut got: Vec<(u32, TocSource)> = staged
        .probe_all(&[0, 1, 2, 3], false, Parts::All)
        .await
        .unwrap()
        .into_iter()
        .map(|(r, _)| (r.layer, r.toc))
        .collect();
    got.sort_by_key(|g| g.0);
    assert_eq!(
        got,
        [
            (0, TocSource::Unpack),
            (1, TocSource::Unpack),
            (2, TocSource::Unpack),
            (3, TocSource::None)
        ]
    );
}

/// The reason of the origin for a layer that is not lazy is the one
/// told, not that of a source listed after it.
#[tokio::test(flavor = "multi_thread")]
async fn the_reason_of_the_origin_for_a_layer_stays() {
    let peers = local(&[], false);
    let registry = local_saying(&[], false, NotLazy::NoToc);
    let cache = local(&[], false);
    let link = |name: &str, f: &LocalFetcher| Link {
        name: name.to_string(),
        conn: FetchConn::new(f.connect().unwrap()).unwrap(),
        idle: TEST_IDLE,
    };
    let staging = tempfile::tempdir().unwrap();
    let staged = StagedFetch::open(
        (
            vec![link("peers", &peers)],
            Some((
                FetchConn::new(registry.connect().unwrap()).unwrap(),
                TEST_IDLE,
            )),
            vec![link("cache", &cache)],
        ),
        staging.path(),
        false,
        ("localhost/a", true),
        Some(b"{}"),
        &manifest(),
    )
    .await
    .unwrap();
    let got = staged.probe_all(&[0], false, Parts::All).await.unwrap();
    assert_eq!(got[0].0.not_lazy, Some(NotLazy::NoToc));
}

/// A fetcher that carries the table of contents and the tar-split of
/// every layer as `carry` says for the parts it is asked for.
struct Carries {
    carry: fn(Parts) -> (bool, bool),
}

#[async_trait]
impl StagingFetcher for Carries {
    fn described(&self) -> Described {
        Described {
            name: "carries".into(),
            capabilities: Vec::new(),
            max_objects: 8,
        }
    }

    async fn probe(
        &self,
        _scope: &Scope,
        layers: Vec<Blob>,
        (_, parts): (bool, Parts),
        out: &Out<Probed>,
    ) -> Result<(), FetcherError> {
        let (toc, ts) = (self.carry)(parts);
        for at in 0..layers.len() as u32 {
            let mut fds = Vec::new();
            let mut file = |yes: bool, bytes: &[u8]| {
                yes.then(|| {
                    velarx_sys::fd::position(
                        &mut fds,
                        velarx_base::sealed::sealed_memory(bytes).unwrap(),
                    )
                })
            };
            let reply = Probed {
                layer: at,
                toc: TocSource::Carried,
                not_lazy: None,
                toc_file: file(toc, b"toc"),
                tarsplit_file: file(ts, b"ts"),
            };
            out.send_with(reply, fds).await.unwrap();
        }
        Ok(())
    }
}

/// A probe asks for the parts of a table of contents it needs, and what
/// a fetcher carries besides is taken too; a fetcher that replies without
/// what was asked for is not heard.
#[tokio::test(flavor = "multi_thread")]
async fn a_probe_gets_the_parts_it_asks_for() {
    let carrying =
        |carry| LocalFetcher::start(Arc::new(Carries { carry }), Limits::default()).unwrap();
    let asked = carrying(|p| (p != Parts::Tarsplit, p != Parts::Toc));
    let staged = pull(&[], &asked).await;
    let got = |parts| {
        let staged = staged.clone();
        async move {
            staged.probe_all(&[0], false, parts).await.unwrap()[0]
                .1
                .clone()
                .map(|t| (t.toc_z, t.ts_z))
        }
    };
    let (toc, ts) = (b"toc".to_vec(), b"ts".to_vec());
    assert_eq!(got(Parts::All).await, Some((toc.clone(), ts.clone())));
    assert_eq!(got(Parts::Toc).await, Some((toc.clone(), Vec::new())));
    assert_eq!(got(Parts::Tarsplit).await, Some((Vec::new(), ts.clone())));
    let both = carrying(|_| (true, true));
    let staged = pull(&[], &both).await;
    let got = staged.probe_all(&[0], false, Parts::Toc).await.unwrap();
    let table = got[0].1.clone().unwrap();
    assert_eq!((table.toc_z, table.ts_z), (toc, ts));
    let wrong = carrying(|_| (true, false));
    let staged = pull(&[], &wrong).await;
    let got = staged
        .probe_all(&[0], false, Parts::Tarsplit)
        .await
        .unwrap();
    assert_eq!((got[0].0.toc, &got[0].1), (TocSource::None, &None));
}

/// The table a fetcher before the origin gave is counted under its
/// name, the one of the origin under the origin.
#[tokio::test(flavor = "multi_thread")]
async fn a_table_is_counted_under_who_gave_it() {
    let both = || {
        LocalFetcher::start(
            Arc::new(Carries {
                carry: |_| (true, true),
            }),
            Limits::default(),
        )
        .unwrap()
    };
    let (peers, registry) = (both(), both());
    let staged = pull(&[("peers", &peers)], &registry).await;
    let got = staged.probe_all(&[0], false, Parts::All).await.unwrap();
    let walked = got[0].1.as_ref().unwrap().walked();
    assert_eq!(walked.bytes, 0);
    assert_eq!(
        walked
            .sources
            .iter()
            .map(|s| (s.name.as_str(), s.bytes))
            .collect::<Vec<_>>(),
        [("peers", 5)]
    );
    let staged = pull(&[], &registry).await;
    let got = staged.probe_all(&[0], false, Parts::All).await.unwrap();
    let walked = got[0].1.as_ref().unwrap().walked();
    assert_eq!((walked.bytes, walked.sources.len()), (5, 0));
}

/// The list is walked as given: the registry fetcher where the sources
/// have it, or nowhere.
#[tokio::test(flavor = "multi_thread")]
async fn the_registry_fetcher_is_where_the_sources_have_it() {
    let (peers, cache, registry) = (local(&[0], false), local(&[1], false), local(&[2], false));
    let link = |name: &str, f: &LocalFetcher| Link {
        name: name.to_string(),
        conn: FetchConn::new(f.connect().unwrap()).unwrap(),
        idle: TEST_IDLE,
    };
    let staging = tempfile::tempdir().unwrap();
    for end in [Some(&registry), None] {
        let staged = StagedFetch::open(
            (
                vec![link("peers", &peers)],
                end.map(|f| (FetchConn::new(f.connect().unwrap()).unwrap(), TEST_IDLE)),
                vec![link("cache", &cache)],
            ),
            staging.path(),
            false,
            ("localhost/a", true),
            Some(b"{}"),
            &manifest(),
        )
        .await
        .unwrap();
        let mut answered: Vec<u32> = staged
            .probe_all(&[0, 1, 2], false, Parts::All)
            .await
            .unwrap()
            .into_iter()
            .filter(|(r, _)| r.toc != TocSource::None)
            .map(|(r, _)| r.layer)
            .collect();
        answered.sort();
        match end {
            Some(_) => {
                assert_eq!(staged.sources(), ["peers", "registry", "cache"]);
                assert_eq!(answered, [0, 1, 2]);
            }
            None => {
                assert_eq!(staged.sources(), ["peers", "cache"]);
                assert_eq!(answered, [0, 1]);
            }
        }
    }
}

/// A fetcher whose connection fails (a peer that restarted: its scope
/// went with it) makes the list stale, so that a service that caches
/// the list opens it anew; one that answers does not.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_fails_makes_the_list_stale() {
    let peers = local(&[0], false);
    let registry = local(&[0], false);
    let staged = pull(&[("peers", &peers)], &registry).await;
    assert!(!staged.stale());
    staged.probe_all(&[0], false, Parts::All).await.unwrap();
    assert!(!staged.stale());
    drop(peers);
    staged.probe_all(&[0], false, Parts::All).await.unwrap();
    assert!(staged.stale(), "the peer is gone");
}

/// A fetcher that refuses the request ends the walk: the request is
/// wrong for every fetcher.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_ends_the_walk() {
    let peers = local(&[], true);
    let registry = local(&[0], false);
    let staged = pull(&[("peers", &peers)], &registry).await;
    assert!(staged.probe_all(&[0], false, Parts::All).await.is_err());
}
