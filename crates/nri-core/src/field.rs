// SPDX-License-Identifier: Apache-2.0
//! The fields of a container that plugins own: the enum `Field` of the proto,
//! which names them in conflicts and numbers them in the owners that a
//! validator plugin is sent.

macro_rules! fields {
    ($($variant:ident = $n:literal,)*) => {
        /// A field of a container that one plugin owns (for a keyed field,
        /// one key of it).  The names and the numbers are those of the enum
        /// `Field` of the proto.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Field {
            $($variant = $n,)*
        }

        impl Field {
            /// Every field, by number.
            pub const ALL: &'static [Field] = &[$(Field::$variant,)*];

            /// The name the proto gives it, which is how a conflict names it.
            pub fn name(self) -> &'static str {
                match self {
                    $(Field::$variant => stringify!($variant),)*
                }
            }
        }
    };
}

fields! {
    Annotations = 1,
    Mounts = 2,
    OciHooks = 3,
    Devices = 4,
    CdiDevices = 5,
    Env = 6,
    Args = 7,
    MemLimit = 8,
    MemReservation = 9,
    MemSwapLimit = 10,
    MemKernelLimit = 11,
    MemTCPLimit = 12,
    MemSwappiness = 13,
    MemDisableOomKiller = 14,
    MemUseHierarchy = 15,
    CPUShares = 16,
    CPUQuota = 17,
    CPUPeriod = 18,
    CPURealtimeRuntime = 19,
    CPURealtimePeriod = 20,
    CPUSetCPUs = 21,
    CPUSetMems = 22,
    PidsLimit = 23,
    HugepageLimits = 24,
    BlockioClass = 25,
    RdtClass = 26,
    CgroupsUnified = 27,
    CgroupsPath = 28,
    OomScoreAdj = 29,
    Rlimits = 30,
    IoPriority = 31,
    SeccompPolicy = 32,
    Namespace = 33,
    Sysctl = 34,
    LinuxNetDevices = 35,
    LinuxSched = 36,
    RdtClosID = 37,
    RdtSchemata = 38,
    RdtEnableMonitoring = 39,
    MemoryPolicy = 40,
}

impl Field {
    /// The number of the proto.
    pub fn number(self) -> i32 {
        self as i32
    }

    /// The field of a number of the proto; `None` for 0 (`None`) and for a
    /// number that is no field.
    pub fn from_number(n: i32) -> Option<Field> {
        usize::try_from(n)
            .ok()
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| Field::ALL.get(i))
            .copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_numbers_are_those_of_the_proto_and_dense() {
        assert_eq!(Field::ALL.len(), 40);
        for (i, f) in Field::ALL.iter().enumerate() {
            assert_eq!(f.number(), i as i32 + 1);
            assert_eq!(Field::from_number(f.number()), Some(*f));
        }
        assert_eq!(Field::from_number(0), None);
        assert_eq!(Field::from_number(41), None);
        assert_eq!(Field::from_number(-1), None);
    }

    #[test]
    fn the_names_are_those_of_the_proto() {
        assert_eq!(Field::Annotations.name(), "Annotations");
        assert_eq!(Field::MemTCPLimit.name(), "MemTCPLimit");
        assert_eq!(Field::CPUSetCPUs.name(), "CPUSetCPUs");
        assert_eq!(Field::RdtClosID.name(), "RdtClosID");
        assert_eq!(Field::LinuxNetDevices.name(), "LinuxNetDevices");
    }
}
