use serde::{Deserialize, Serialize};

/// Confidentiality level in the 2D IFC lattice: `Public ⊑ Internal ⊑ Secret`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Conf {
    Public,
    Internal,
    Secret,
}

impl Conf {
    pub fn leq(self, other: Self) -> bool {
        (self as u8) <= (other as u8)
    }

    pub fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Secret, _) | (_, Self::Secret) => Self::Secret,
            (Self::Internal, _) | (_, Self::Internal) => Self::Internal,
            (Self::Public, Self::Public) => Self::Public,
        }
    }

    pub fn meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::Public, _) | (_, Self::Public) => Self::Public,
            (Self::Internal, _) | (_, Self::Internal) => Self::Internal,
            (Self::Secret, Self::Secret) => Self::Secret,
        }
    }
}

/// Integrity level in the 2D IFC lattice: `Untrusted ⊑ Verified ⊑ Trusted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Integ {
    Untrusted,
    Verified,
    Trusted,
}

impl Integ {
    pub fn leq(self, other: Self) -> bool {
        (self as u8) <= (other as u8)
    }

    pub fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Trusted, _) | (_, Self::Trusted) => Self::Trusted,
            (Self::Verified, _) | (_, Self::Verified) => Self::Verified,
            (Self::Untrusted, Self::Untrusted) => Self::Untrusted,
        }
    }

    pub fn meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::Untrusted, _) | (_, Self::Untrusted) => Self::Untrusted,
            (Self::Verified, _) | (_, Self::Verified) => Self::Verified,
            (Self::Trusted, Self::Trusted) => Self::Trusted,
        }
    }
}

/// Product 2D security label `(Conf, Integ)` mirroring `Airlock.SecurityLabel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecurityLabel {
    pub conf: Conf,
    pub integ: Integ,
}

impl SecurityLabel {
    pub const CLEAN: Self = Self {
        conf: Conf::Public,
        integ: Integ::Trusted,
    };

    pub fn taint_combine(self, source: Self) -> Self {
        Self {
            conf: self.conf.join(source.conf),
            integ: self.integ.meet(source.integ),
        }
    }

    pub fn conf_allows_sink(self, sink: Self) -> bool {
        self.conf.leq(sink.conf)
    }

    pub fn integ_allows_sink(self, sink: Self) -> bool {
        sink.integ.leq(self.integ)
    }

    pub fn can_flow_to_sink(self, sink: Self) -> bool {
        self.conf_allows_sink(sink) && self.integ_allows_sink(sink)
    }
}
