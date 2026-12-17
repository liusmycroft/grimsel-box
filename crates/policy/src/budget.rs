//! A per-thread time budget that bounds each remote policy call made for one native request.
//!
//! | Item | Role |
//! | --- | --- |
//! | [`CallBudget`] | Scoped guard a caller holds while it asks policy for one request |
//! | [`RuntimeCacheGrant`] | The remote authority's offer to reuse a clean read-only runtime decision |
use std::cell::Cell;
use std::marker::PhantomData;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Scope {
    deadline: Instant,
    leg: Duration,
    timed_out: bool,
}

thread_local! {
    static ACTIVE: Cell<Option<Scope>> = const { Cell::new(None) };
}

/// Bounds every remote decide and record call this thread makes while the guard lives.
///
/// Each call waits at most `leg`, and never past `deadline`. A call the budget cut short fails
/// closed, and [`CallBudget::timed_out`] reports it so the caller can refuse the request without
/// treating the refusal as a broken policy history.
#[must_use = "the budget applies only while the guard lives"]
pub struct CallBudget {
    previous: Option<Scope>,
    _thread: PhantomData<*const ()>,
}

impl CallBudget {
    /// Enter a budget ending at `deadline` whose single remote calls take at most `leg`.
    pub fn enter(deadline: Instant, leg: Duration) -> Self {
        let previous = ACTIVE.with(|active| {
            active.replace(Some(Scope {
                deadline,
                leg,
                timed_out: false,
            }))
        });
        Self {
            previous,
            _thread: PhantomData,
        }
    }

    /// Whether a remote call under this budget timed out or found no time left.
    #[must_use]
    pub fn timed_out(&self) -> bool {
        ACTIVE.with(|active| active.get().is_some_and(|scope| scope.timed_out))
    }
}

impl Drop for CallBudget {
    fn drop(&mut self) {
        ACTIVE.with(|active| active.set(self.previous));
    }
}

/// The deadline of the next remote call on this thread, or `None` outside any budget.
pub(crate) fn call_deadline() -> Option<Instant> {
    ACTIVE.with(|active| {
        active
            .get()
            .map(|scope| scope.deadline.min(Instant::now() + scope.leg))
    })
}

/// Note that a remote call under the active budget timed out; outside a budget this does nothing.
pub(crate) fn note_timeout() {
    ACTIVE.with(|active| {
        if let Some(mut scope) = active.get() {
            scope.timed_out = true;
            active.set(Some(scope));
        }
    });
}

/// The remote authority's statement that one allowed read is a clean read-only runtime access.
///
/// A caller may reuse the decision for the same object and operation while the authority keeps
/// the same `generation` and `policy_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RuntimeCacheGrant {
    /// The policy generation that evaluated the request.
    pub generation: u64,
    /// The digest of the policy that evaluated the request.
    pub policy_hash: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_budget_bounds_each_call_and_restores_the_outer_scope() {
        assert!(call_deadline().is_none());
        note_timeout();
        let start = Instant::now();
        let outer = CallBudget::enter(start + Duration::from_secs(4), Duration::from_millis(1500));
        let leg = call_deadline().expect("budget active");
        assert!(leg <= Instant::now() + Duration::from_millis(1500));
        assert!(!outer.timed_out());
        {
            let inner = CallBudget::enter(start, Duration::from_secs(10));
            assert!(call_deadline().expect("inner budget") <= start + Duration::from_millis(1));
            note_timeout();
            assert!(inner.timed_out());
        }
        assert!(
            !outer.timed_out(),
            "the inner timeout belongs to the inner budget"
        );
        note_timeout();
        assert!(outer.timed_out());
        drop(outer);
        assert!(call_deadline().is_none());
    }
}
