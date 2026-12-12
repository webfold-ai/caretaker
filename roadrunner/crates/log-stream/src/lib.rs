//! Job log chunking, redaction, and resumable upload — **not yet built.** `runner_core::EventSink`
//! (the executor's live-output callback) is the producer side this will eventually sit behind;
//! for now `Executor::run` callers get raw stdout/stderr chunks with no redaction or resumability.
//! Secret redaction in particular is a real gap, not a nice-to-have — do not wire a job's real
//! credentials through the current `EventSink` path assuming it's safe.
