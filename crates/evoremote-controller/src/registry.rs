//! Gate mirroring EvoPlugin-Spec PR#10 (`registry/host-invoke-methods.json`)
//! plus its read-only counterparts snapshot.
//!
//! Status is authoritative for whether a method may be executed or requested
//! by a handoff package. This batch registers four `mutation=true` candidates
//! as `candidate_not_open`; none of them is open.

use evoremote_protocol::e2::RegistryEntryView;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodStatus {
    OpenReadOnly,
    CandidateNotOpen,
}

impl MethodStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenReadOnly => "open_read_only",
            Self::CandidateNotOpen => "candidate_not_open",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostInvokeMethod {
    pub service: &'static str,
    pub method: &'static str,
    pub capability: &'static str,
    pub mutation: bool,
    pub idempotent: bool,
    pub since: &'static str,
    pub status: MethodStatus,
}

impl HostInvokeMethod {
    pub fn view(&self) -> RegistryEntryView {
        RegistryEntryView {
            service: self.service,
            method: self.method,
            capability: self.capability,
            mutation: self.mutation,
            idempotent: self.idempotent,
            since: self.since,
            status: self.status.as_str(),
        }
    }
}

pub const HOST_INVOKE_REGISTRY: &[HostInvokeMethod] = &[
    // PR#10 first batch: mutation=true, registered candidates, not open.
    HostInvokeMethod {
        service: "schedule",
        method: "schedule",
        capability: "schedule.write",
        mutation: true,
        idempotent: false,
        since: "0.7.42",
        status: MethodStatus::CandidateNotOpen,
    },
    HostInvokeMethod {
        service: "secrets",
        method: "put",
        capability: "secrets.own",
        mutation: true,
        idempotent: true,
        since: "0.7.42",
        status: MethodStatus::CandidateNotOpen,
    },
    HostInvokeMethod {
        service: "secrets",
        method: "delete",
        capability: "secrets.own",
        mutation: true,
        idempotent: true,
        since: "0.7.42",
        status: MethodStatus::CandidateNotOpen,
    },
    HostInvokeMethod {
        service: "secrets",
        method: "clear",
        capability: "secrets.own",
        mutation: true,
        idempotent: true,
        since: "0.7.42",
        status: MethodStatus::CandidateNotOpen,
    },
    // Existing mutation=false read counterparts already present on the host.
    HostInvokeMethod {
        service: "schedule",
        method: "list",
        capability: "schedule.read",
        mutation: false,
        idempotent: true,
        since: "0.7.42",
        status: MethodStatus::OpenReadOnly,
    },
    HostInvokeMethod {
        service: "schedule",
        method: "get",
        capability: "schedule.read",
        mutation: false,
        idempotent: true,
        since: "0.7.42",
        status: MethodStatus::OpenReadOnly,
    },
    HostInvokeMethod {
        service: "secrets",
        method: "list",
        capability: "secrets.own",
        mutation: false,
        idempotent: true,
        since: "0.7.42",
        status: MethodStatus::OpenReadOnly,
    },
    HostInvokeMethod {
        service: "secrets",
        method: "get",
        capability: "secrets.own",
        mutation: false,
        idempotent: true,
        since: "0.7.42",
        status: MethodStatus::OpenReadOnly,
    },
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    UnknownMethod,
    NotOpen { status: &'static str },
}

pub fn lookup(service: &str, method: &str) -> Option<&'static HostInvokeMethod> {
    HOST_INVOKE_REGISTRY
        .iter()
        .find(|entry| entry.service == service && entry.method == method)
}

/// Status gate: only entries whose status is open (the read-only snapshot)
/// pass. All mutation=true candidates remain `candidate_not_open`.
pub fn authorize(service: &str, method: &str) -> Result<&'static HostInvokeMethod, RegistryError> {
    let entry = lookup(service, method).ok_or(RegistryError::UnknownMethod)?;
    match entry.status {
        MethodStatus::OpenReadOnly => Ok(entry),
        MethodStatus::CandidateNotOpen => Err(RegistryError::NotOpen {
            status: entry.status.as_str(),
        }),
    }
}

pub fn views() -> Vec<RegistryEntryView> {
    HOST_INVOKE_REGISTRY.iter().map(HostInvokeMethod::view).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutation_candidates_are_registered_but_not_open() {
        for (service, method, capability, idempotent) in [
            ("schedule", "schedule", "schedule.write", false),
            ("secrets", "put", "secrets.own", true),
            ("secrets", "delete", "secrets.own", true),
            ("secrets", "clear", "secrets.own", true),
        ] {
            let entry = lookup(service, method).unwrap();
            assert!(entry.mutation);
            assert_eq!(entry.capability, capability);
            assert_eq!(entry.idempotent, idempotent);
            assert_eq!(entry.status, MethodStatus::CandidateNotOpen);
            assert_eq!(
                authorize(service, method),
                Err(RegistryError::NotOpen {
                    status: "candidate_not_open"
                }),
                "{service}.{method} must stay closed"
            );
        }
        assert_eq!(authorize("secrets", "get").unwrap().service, "secrets");
        assert_eq!(authorize("schedule", "list").unwrap().mutation, false);
        assert_eq!(authorize("secrets", "put;rm"), Err(RegistryError::UnknownMethod));
        assert_eq!(authorize("schedule", "schedule").unwrap_err(), RegistryError::NotOpen { status: "candidate_not_open" });
    }
}
