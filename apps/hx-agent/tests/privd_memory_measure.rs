//! The measurement of `MemoryMax=` for `hx-privd.service` (ipc.md section 36, decision 24; step
//! W5b-3, and open item Q-H5). **Ignored by default: CI must not run it.** It moves several GiB
//! through unix sockets and locks several hundred MiB of RAM.
//!
//! ```text
//! cargo test --release -j 4 -p hx-agent --test privd_memory_measure -- --ignored --nocapture privd_memory_worst_case
//! ```
//!
//! # What is measured
//!
//! **Only privd's side**, in a child process: this test binary re-executes itself with the marker
//! `HX_PRIVD_MEASURE_CHILD` set, so that `privd_memory_child` runs the privd half and nothing
//! else. The fake backup workers, the fake Drive helper and the fake Incus run in the parent and
//! talk to the child over real unix sockets, so a fake that buffers an upload never shares the
//! measured process. The parent samples `/proc/<child>/status` every 10 ms (the measured process
//! has no sampler thread of its own) and the child reports its own `VmHWM`, CPU time (`getrusage`)
//! and the job outcomes.
//!
//! The child does what `hx-privd` does at start: `hardening::apply()` (`mlockall(MCL_CURRENT |
//! MCL_FUTURE)`, the harness fails if it does not succeed), then a tokio multi-thread runtime of 4
//! workers with the default blocking pool (`bin/hx-privd.rs`). It then drives:
//!
//! * 4 concurrent BACKUP jobs through the real `JobRunner` and relay (`FakeHost` and `FakeEnv` are
//!   the runner's existing test fakes; the clock is the real monotonic clock with the production
//!   timers). Each fake worker keeps 4 writes of 72 MiB (the Drive helper's cap: a 64 MiB pack
//!   plus one 8 MiB chunk) and 4 reads of 32 MiB outstanding at once, at full speed, with no
//!   delay, round after round;
//! * a fifth job, which must be refused `RelayBusy` (`BUSY` on the wire);
//! * 8 concurrent requests to a fake Incus socket through `hx_provision::incus::Client` (the real
//!   client over `UnixTransport`), each answered with a body at the cap of `MAX_BODY` (4 MiB since W5b-3). Eight is what the
//!   real code path allows: at most 4 gateway and 4 admin connections (`MAX_CONNECTIONS_PER_ROLE`),
//!   one command at a time on each. The fake holds the 8 responses back until all 8 have arrived,
//!   so that the 8 bodies are held at once, round after round.
//!
//! Incus mode `instances` (default) calls `Client::list_restore_targets()` (`GET /1.0/instances?recursion=1`, the listing recovery really makes) on synthetic instance records of about 6 KiB up to the cap; mode `images` calls `Client::list_images()` on image records (the cheapest decode);
//! the body is collected, parsed into a `serde_json::Value`, cloned and decoded, which is what
//! privd really does with a listing. Mode `raw` stops at the transport (the body only). All are
//! reported, because decision 24's estimate counted the bodies only.
//!
//! # Knobs (environment variables, all optional)
//!
//! `HX_MEASURE_ROUNDS` (default 3): writes per slot per job, so each job relays `4 * rounds` writes.
//! `HX_MEASURE_INCUS` (`instances`, `images`, `raw` or `off`; default `instances`). `HX_MEASURE_RELAY` (`on` or `off`;
//! default `on`). `HX_MEASURE_INCUS_ROUNDS` (default 6): rounds of 8 requests, when no relay runs (with the relay the Incus load lasts as long as the jobs). `HX_MEASURE_INCUS_MIB` (default and at most the cap, `MAX_BODY`, in MiB): the size of the Incus body.
//!
//! # Reading the figures
//!
//! The test binary's own text and libraries are larger than `hx-privd`'s and are locked in full by
//! `mlockall`, so the baseline and the peaks overestimate (conservative). The report prints the
//! baseline (after `mlockall`, the runtime and the runner exist, before any work) so that the
//! growth can be read apart from it.

mod backup_common;

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use backup_common::{KEY, WorkerPeer, sha};
use bytes::Bytes;
use hx_agent::privd::backup::clock::SystemMono;
use hx_agent::privd::backup::runner::{JobRunner, RepoPassword, StartError};
use hx_agent::privd::backup::spec::{BackupParams, JobSpec};
use hx_agent::privd::backup::testing::{FakeEnv, FakeHost, StartInfo};
use hx_agent::privd::backup::{BackupConfig, Timing};
use hx_agent::privd::hardening;
use hx_ipc::frame::Decoder;
use hx_ipc::recv::NoCmsgReader;
use hx_ipc::repo::pb::{self, ErrorClass, ObjectType, repo_frame::Frame as F};
use hx_ipc::repo::{self, Endpoint, Incoming, RepoFramePolicy, encode_data_header, encode_message};
use hx_provision::incus::{Client, Request, Transport, UnixTransport};

const MIB: usize = 1 << 20;
const GIB: f64 = (1u64 << 30) as f64;
/// A write at the Drive helper's cap: a 64 MiB pack plus one 8 MiB chunk.
const WRITE_LEN: usize = 72 * MIB;
/// A download.
const READ_LEN: usize = 32 * MIB;
/// Writes in flight per job (`MAX_OUTSTANDING_WRITES`) and reads beside them (8 outstanding in all).
const WRITES: usize = 4;
const READS: usize = 4;
/// Concurrent Incus requests: 4 gateway + 4 admin connections.
const INCUS_CONCURRENCY: usize = 8;
/// The Incus body cap of `hx_provision::incus::MAX_BODY` (4 MiB), with a little headroom for the
/// envelope. `HX_MEASURE_INCUS_MIB` measures a smaller body (what a lower cap would cost).
fn incus_body() -> usize {
    let cap_mib = hx_provision::incus::MAX_BODY / MIB;
    (env_usize("HX_MEASURE_INCUS_MIB", cap_mib).min(cap_mib) * MIB).saturating_sub(4096)
}
const JOBS: usize = 4;
const MARK: &str = "@@";

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn env_usize(name: &str, default: usize) -> usize {
    env_or(name, &default.to_string())
        .parse()
        .unwrap_or(default)
}

// ----- /proc ------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
struct Status {
    vm_rss_kb: u64,
    vm_hwm_kb: u64,
    vm_lck_kb: u64,
    vm_size_kb: u64,
    threads: u64,
}

fn parse_status(text: &str) -> Status {
    let mut s = Status::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let n: u64 = v
            .split_whitespace()
            .next()
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
        match k {
            "VmRSS" => s.vm_rss_kb = n,
            "VmHWM" => s.vm_hwm_kb = n,
            "VmLck" => s.vm_lck_kb = n,
            "VmSize" => s.vm_size_kb = n,
            "Threads" => s.threads = n,
            _ => {}
        }
    }
    s
}

fn read_status(path: &str) -> Option<Status> {
    std::fs::read_to_string(path).ok().map(|t| parse_status(&t))
}

fn mib(kb: u64) -> f64 {
    kb as f64 / 1024.0
}

fn encode_status(s: &Status) -> String {
    format!(
        "rss={} hwm={} lck={} size={} threads={}",
        s.vm_rss_kb, s.vm_hwm_kb, s.vm_lck_kb, s.vm_size_kb, s.threads
    )
}

fn decode_kv(text: &str) -> HashMap<String, String> {
    text.split_whitespace()
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn status_from_kv(kv: &HashMap<String, String>) -> Status {
    let g = |k: &str| kv.get(k).and_then(|v| v.parse().ok()).unwrap_or(0);
    Status {
        vm_rss_kb: g("rss"),
        vm_hwm_kb: g("hwm"),
        vm_lck_kb: g("lck"),
        vm_size_kb: g("size"),
        threads: g("threads"),
    }
}

fn cpu_seconds() -> (f64, f64) {
    // SAFETY: `getrusage` writes into the zeroed struct we pass and reads nothing else.
    let ru = unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut ru), 0);
        ru
    };
    let tv = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    (tv(ru.ru_utime), tv(ru.ru_stime))
}

// ----- framing helpers for the fakes (no link state machine: the fakes are simple) ---------------

struct Rx {
    stream: UnixStream,
    dec: Decoder<RepoFramePolicy>,
    me: Endpoint,
}

impl Rx {
    fn new(stream: UnixStream, me: Endpoint) -> Self {
        Self {
            stream,
            dec: Decoder::new(RepoFramePolicy::new(me)),
            me,
        }
    }

    /// The next frame; `None` at the end of the stream or on an error.
    fn next(&mut self) -> Option<Incoming> {
        let raw = self.dec.read_from(&mut NoCmsgReader(&self.stream)).ok()??;
        repo::decode(raw, self.me).ok()
    }
}

fn msg(me: Endpoint, f: F) -> Vec<u8> {
    encode_message(&pb::RepoFrame { frame: Some(f) }, me.peer()).unwrap()
}

fn respond(me: Endpoint, req_id: u64, r: pb::repo_response::Result) -> Vec<u8> {
    msg(
        me,
        F::Response(pb::RepoResponse {
            req_id,
            result: Some(r),
        }),
    )
}

// ----- the fake Drive helper: one thread pair per connection, never buffers an upload ------------

enum DriveOut {
    /// A small frame, written at once.
    Bytes(Vec<u8>),
    /// A download: `ReadBegin` was queued; send `len` bytes of the shared object as 1 MiB frames.
    Download {
        stream: u64,
        len: usize,
    },
    Ping(u64),
}

fn serve_drive(conn: UnixStream, object: Arc<Vec<u8>>) {
    let me = Endpoint::DriveHelper;
    let write_half = conn.try_clone().expect("clone the drive stream");
    let (tx, rx) = mpsc::channel::<DriveOut>();
    // The writer owns the write side alone and never waits for the reader, so that a reader that
    // is blocked can never be the reason a download cannot be written (and the reverse).
    let writer_object = object.clone();
    let writer = std::thread::spawn(move || {
        let object = writer_object;
        let mut w = write_half;
        let mut downloads: Vec<(u64, usize)> = Vec::new();
        loop {
            // Small frames first; a download is one frame at a time between them.
            loop {
                match rx.try_recv() {
                    Ok(DriveOut::Bytes(b)) => {
                        if w.write_all(&b).is_err() {
                            return;
                        }
                    }
                    Ok(DriveOut::Download { stream, len }) => downloads.push((stream, len)),
                    Ok(DriveOut::Ping(nonce)) => {
                        let b = msg(me, F::Pong(pb::Pong { nonce }));
                        if w.write_all(&b).is_err() {
                            return;
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => return,
                }
            }
            if downloads.is_empty() {
                match rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(DriveOut::Bytes(b)) => {
                        if w.write_all(&b).is_err() {
                            return;
                        }
                    }
                    Ok(DriveOut::Download { stream, len }) => downloads.push((stream, len)),
                    Ok(DriveOut::Ping(nonce)) => {
                        let b = msg(me, F::Pong(pb::Pong { nonce }));
                        if w.write_all(&b).is_err() {
                            return;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                }
                continue;
            }
            // One frame of each running download, round robin.
            let mut i = 0;
            while i < downloads.len() {
                let (stream, left) = downloads[i];
                let n = left.min(MIB);
                let end = n == left;
                let off = object.len().saturating_sub(left);
                let Ok(h) = encode_data_header(stream, end, n) else {
                    return;
                };
                if w.write_all(&h).is_err() || w.write_all(&object[off..off + n]).is_err() {
                    return;
                }
                if end {
                    downloads.swap_remove(i);
                } else {
                    downloads[i].1 -= n;
                    i += 1;
                }
            }
        }
    });
    let mut rx = Rx::new(conn, me);
    let mut uploads: HashMap<u64, usize> = HashMap::new();
    while let Some(incoming) = rx.next() {
        match incoming {
            Incoming::Data(d) => {
                let got = uploads.entry(d.stream_id).or_insert(0);
                *got += d.payload.len();
                if d.end {
                    uploads.remove(&d.stream_id);
                    let _ = tx.send(DriveOut::Bytes(respond(
                        me,
                        d.stream_id,
                        pb::repo_response::Result::Done(pb::Done {}),
                    )));
                }
            }
            Incoming::Secret(_) => break,
            Incoming::Message(m) => match m.frame {
                Some(F::Hello(_)) => {
                    let _ = tx.send(DriveOut::Bytes(msg(
                        me,
                        F::HelloAck(pb::HelloAck {
                            major: 1,
                            minor: 0,
                            software: "hx-fake-drive".into(),
                        }),
                    )));
                }
                Some(F::Ping(p)) => {
                    let _ = tx.send(DriveOut::Ping(p.nonce));
                }
                Some(F::Bye(_)) => break,
                Some(F::CancelRequest(c)) => {
                    uploads.remove(&c.req_id);
                    let _ = tx.send(DriveOut::Bytes(respond(
                        me,
                        c.req_id,
                        pb::repo_response::Result::Error(pb::RepoError {
                            class: ErrorClass::Cancelled as i32,
                            retry_after_ms: 0,
                        }),
                    )));
                }
                Some(F::Request(r)) => {
                    use pb::repo_request::Op;
                    let id = r.req_id;
                    let done = || respond(me, id, pb::repo_response::Result::Done(pb::Done {}));
                    match r.op {
                        Some(Op::Write(_)) => {
                            uploads.insert(id, 0);
                        }
                        Some(Op::ReadFull(_)) => {
                            let _ = tx.send(DriveOut::Bytes(respond(
                                me,
                                id,
                                pb::repo_response::Result::ReadBegin(pb::ReadBegin {
                                    size: object.len() as u32,
                                }),
                            )));
                            let _ = tx.send(DriveOut::Download {
                                stream: id,
                                len: object.len(),
                            });
                        }
                        Some(Op::List(_)) => {
                            let _ = tx.send(DriveOut::Bytes(respond(
                                me,
                                id,
                                pb::repo_response::Result::ListPage(pb::ListPage {
                                    entries: vec![],
                                    last: true,
                                }),
                            )));
                        }
                        Some(Op::Quota(_)) => {
                            let _ = tx.send(DriveOut::Bytes(respond(
                                me,
                                id,
                                pb::repo_response::Result::QuotaResult(pb::QuotaResult {
                                    limit: 0,
                                    usage: 0,
                                    usage_in_trash: 0,
                                }),
                            )));
                        }
                        // OpenRepo, Create, Remove, SetUploadRate, ReadPartial (not used).
                        _ => {
                            let _ = tx.send(DriveOut::Bytes(done()));
                        }
                    }
                }
                _ => {}
            },
        }
    }
    drop(tx);
    let _ = writer.join();
}

// ----- the fake worker: a reader thread and one sender, so that neither can block the other ------

enum Ev {
    WriteDone,
    ReadDone,
    Failed(i32),
}

struct WorkerStats {
    up: AtomicU64,
    down: AtomicU64,
}

/// One job's worker. Keeps `WRITES` writes and `READS` reads outstanding until it has done
/// `rounds * WRITES` writes and as many reads, then ends the job with its result.
fn run_worker(socket: &Path, bodies: &[Arc<Vec<u8>>], rounds: usize, stats: &WorkerStats) {
    let w = WorkerPeer::accept(socket);
    // The handshake is done; from here the fake uses the raw stream, split in two.
    let stream = w.p.stream.try_clone().expect("clone the worker stream");
    let read_half = w.p.stream.try_clone().expect("clone the worker stream");
    drop(w);
    let (ev_tx, ev_rx) = mpsc::channel::<Ev>();
    let down = Arc::new(AtomicU64::new(0));
    let down2 = down.clone();
    let reader = std::thread::spawn(move || {
        let mut rx = Rx::new(read_half, Endpoint::Worker);
        while let Some(i) = rx.next() {
            match i {
                Incoming::Data(d) => {
                    down2.fetch_add(d.payload.len() as u64, Ordering::Relaxed);
                    if d.end {
                        let _ = ev_tx.send(Ev::ReadDone);
                    }
                }
                Incoming::Message(m) => match m.frame {
                    Some(F::Response(r)) => match r.result {
                        Some(pb::repo_response::Result::Done(_)) => {
                            let _ = ev_tx.send(Ev::WriteDone);
                        }
                        Some(pb::repo_response::Result::Error(e)) => {
                            let _ = ev_tx.send(Ev::Failed(e.class));
                        }
                        _ => {}
                    },
                    // A `Ping` is not answered: the traffic itself keeps the link from being silent
                    // for the few seconds a run takes, and answering would need the write side.
                    Some(F::Bye(_) | F::Cancel(_)) => break,
                    _ => {}
                },
                Incoming::Secret(_) => {}
            }
        }
    });
    let mut out = stream;
    let mut next_id: u64 = 1;
    let total_writes = rounds * WRITES;
    let (mut writes_started, mut reads_started) = (0usize, 0usize);
    // (request id, body index, next frame offset) of the writes that still send.
    let mut sending: Vec<(u64, usize, usize)> = Vec::new();
    let mut writes_open = 0usize;
    let mut reads_open = 0usize;
    let mut writes_done = 0usize;
    let mut reads_done = 0usize;
    let ids: Vec<[u8; 32]> = bodies.iter().map(|b| sha(b)).collect();
    let mut failed: Option<i32> = None;
    let send_msg = |out: &mut UnixStream, f: F| out.write_all(&msg(Endpoint::Worker, f)).is_ok();
    while (writes_done < total_writes || reads_done < total_writes) && failed.is_none() {
        // Top up.
        while writes_open < WRITES && writes_started < total_writes {
            let b = writes_started % bodies.len();
            let id = next_id;
            next_id += 1;
            let ok = send_msg(
                &mut out,
                F::Request(pb::RepoRequest {
                    req_id: id,
                    op: Some(pb::repo_request::Op::Write(pb::Write {
                        object_type: ObjectType::Pack as i32,
                        id: Bytes::copy_from_slice(&ids[b]),
                        size: bodies[b].len() as u32,
                    })),
                }),
            );
            assert!(ok, "the link to privd broke");
            sending.push((id, b, 0));
            writes_open += 1;
            writes_started += 1;
        }
        while reads_open < READS && reads_started < total_writes {
            let id = next_id;
            next_id += 1;
            let ok = send_msg(
                &mut out,
                F::Request(pb::RepoRequest {
                    req_id: id,
                    op: Some(pb::repo_request::Op::ReadFull(pb::ReadFull {
                        object_type: ObjectType::Pack as i32,
                        id: Bytes::copy_from_slice(&ids[reads_started % ids.len()]),
                    })),
                }),
            );
            assert!(ok, "the link to privd broke");
            reads_open += 1;
            reads_started += 1;
        }
        // One 1 MiB frame of every body that is being sent, round robin.
        let mut i = 0;
        while i < sending.len() {
            let (id, b, off) = sending[i];
            let body = &bodies[b];
            let n = (body.len() - off).min(MIB);
            let end = off + n == body.len();
            let h = encode_data_header(id, end, n).unwrap();
            if out.write_all(&h).is_err() || out.write_all(&body[off..off + n]).is_err() {
                failed = Some(-1);
                break;
            }
            stats.up.fetch_add(n as u64, Ordering::Relaxed);
            if end {
                sending.swap_remove(i);
            } else {
                sending[i].2 += n;
                i += 1;
            }
        }
        // Collect what has been answered; wait (for one event) only when nothing is left to send.
        let mut wait = sending.is_empty();
        loop {
            let ev = if wait {
                ev_rx.recv_timeout(Duration::from_secs(60))
            } else {
                ev_rx.try_recv().map_err(|e| match e {
                    mpsc::TryRecvError::Empty => mpsc::RecvTimeoutError::Timeout,
                    mpsc::TryRecvError::Disconnected => mpsc::RecvTimeoutError::Disconnected,
                })
            };
            wait = false;
            match ev {
                Ok(Ev::WriteDone) => {
                    writes_open -= 1;
                    writes_done += 1;
                }
                Ok(Ev::ReadDone) => {
                    reads_open -= 1;
                    reads_done += 1;
                }
                Ok(Ev::Failed(class)) => {
                    failed = Some(class);
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => break,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    failed = Some(-2);
                    break;
                }
            }
        }
    }
    stats
        .down
        .fetch_add(down.load(Ordering::Relaxed), Ordering::Relaxed);
    if failed.is_none() {
        // The snapshot object and the result, as a real backup worker ends.
        let snap = vec![9u8; 100];
        let sid = sha(&snap);
        let id = next_id;
        let _ = send_msg(
            &mut out,
            F::Request(pb::RepoRequest {
                req_id: id,
                op: Some(pb::repo_request::Op::Write(pb::Write {
                    object_type: ObjectType::Snapshot as i32,
                    id: Bytes::copy_from_slice(&sid),
                    size: snap.len() as u32,
                })),
            }),
        );
        let _ = out.write_all(&encode_data_header(id, true, snap.len()).unwrap());
        let _ = out.write_all(&snap);
        let _ = ev_rx.recv_timeout(Duration::from_secs(30));
        let _ = send_msg(
            &mut out,
            F::Result(pb::JobResult {
                ok: true,
                snapshot_id: Bytes::copy_from_slice(&sid),
                ..Default::default()
            }),
        );
        let _ = send_msg(&mut out, F::Bye(pb::Bye {}));
    } else {
        let _ = send_msg(
            &mut out,
            F::Result(pb::JobResult {
                ok: false,
                error: pb::WorkerError::Cancelled as i32,
                ..Default::default()
            }),
        );
        let _ = send_msg(&mut out, F::Bye(pb::Bye {}));
    }
    let _ = out.shutdown(std::net::Shutdown::Both);
    let _ = reader.join();
    if let Some(c) = failed {
        println!("{MARK}WORKERFAIL {c}");
    }
}

// ----- the fake Incus: HTTP over a unix socket, the 8 responses released together ----------------

struct Gate {
    arrived: Mutex<usize>,
    cv: Condvar,
}

fn serve_incus(mut conn: UnixStream, body: Arc<Vec<u8>>, gate: Arc<Gate>, group: usize) {
    // Read the request head (a GET with no body).
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match std::io::Read::read(&mut conn, &mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    // Hold the answer until `group` requests are in, so that all of their bodies are alive at once
    // (a bounded wait: a short round must not hang the run).
    {
        let mut g = gate.arrived.lock().unwrap();
        *g += 1;
        let round_end = ((*g - 1) / group + 1) * group;
        let until = Instant::now() + Duration::from_secs(10);
        gate.cv.notify_all();
        while *g < round_end {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            g = gate.cv.wait_timeout(g, left).unwrap().0;
        }
    }
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if conn.write_all(head.as_bytes()).is_err() {
        return;
    }
    for chunk in body.chunks(256 * 1024) {
        if conn.write_all(chunk).is_err() {
            return;
        }
    }
}

/// A sync envelope whose metadata is a list of synthetic instance records of about 6 KiB (config,
/// devices, expanded_config and expanded_devices maps as `GET /1.0/instances?recursion=1` returns
/// them), `target` bytes in all. A few records carry the `user.hx.kind` marker that
/// `list_restore_targets` looks for.
fn instance_listing(target: usize) -> Vec<u8> {
    let head = br#"{"type":"sync","status":"Success","status_code":200,"operation":"","error_code":0,"error":"","metadata":["#;
    let tail = b"]}";
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(head);
    let kv = |prefix: &str, n: usize, i: u64| -> String {
        (0..n)
            .map(|k| {
                format!(
                    r#""{prefix}.key-{k:02}":"value-{i}-{k}-0123456789abcdef0123456789abcdef0123456789""#
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let devices = |n: usize| -> String {
        (0..n)
            .map(|k| {
                format!(
                    r#""dev{k}":{{"type":"disk","path":"/mnt/dev{k}","source":"/var/lib/incus/storage-pools/hx/custom/vol{k}","pool":"hx","readonly":"false"}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut i = 0u64;
    let mut records = 0usize;
    loop {
        let marker = if i.is_multiple_of(50) {
            r#""user.hx.kind":"restore-target","user.hx.job":"00112233445566778899aabbccddeeff","#
        } else {
            ""
        };
        let rec = format!(
            r#"{{"architecture":"x86_64","config":{{{marker}"image.os":"Ubuntu","image.release":"noble","limits.cpu":"2","limits.memory":"4GiB","volatile.base_image":"{fp:064x}","volatile.eth0.hwaddr":"10:66:6a:00:00:{m:02x}",{cfg}}},"devices":{{{dev}}},"ephemeral":false,"profiles":["default","hx"],"stateful":false,"description":"desktop {i}","created_at":"2026-11-01T00:00:00Z","expanded_config":{{"image.os":"Ubuntu","limits.cpu":"2",{ecfg}}},"expanded_devices":{{{edev},"eth0":{{"name":"eth0","network":"hxbr0","type":"nic"}},"root":{{"path":"/","pool":"hx","type":"disk","size":"40GiB"}}}},"name":"hx-{i:08x}","status":"Running","status_code":103,"last_used_at":"2026-11-02T00:00:00Z","location":"none","type":"container","project":"default"}}"#,
            fp = (i as u128).wrapping_mul(0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835),
            m = i % 256,
            cfg = kv("user.test", 22, i),
            ecfg = kv("user.expanded", 30, i),
            dev = devices(4),
            edev = devices(4),
        );
        if out.len() + rec.len() + tail.len() + 1 > target {
            break;
        }
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(rec.as_bytes());
        i += 1;
        records += 1;
    }
    out.extend_from_slice(tail);
    println!(
        "instance records: {records}, average {} bytes",
        out.len() / records.max(1)
    );
    out
}

/// A sync envelope whose metadata is a list of image records, `target` bytes in all.
fn image_listing(target: usize) -> Vec<u8> {
    let head = br#"{"type":"sync","status":"Success","status_code":200,"operation":"","error_code":0,"error":"","metadata":["#;
    let tail = b"]}";
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(head);
    let mut i = 0u64;
    loop {
        let rec = format!(
            r#"{{"aliases":[{{"name":"hx-img-ubuntu-24.04-xfce-{i}","description":""}}],"architecture":"x86_64","cached":false,"filename":"ubuntu-24.04-xfce-{i}.tar.xz","fingerprint":"{fp:064x}","size":{size},"type":"container","created_at":"2026-11-01T00:00:00Z","last_used_at":"2026-11-02T00:00:00Z","uploaded_at":"2026-11-01T00:00:01Z","expires_at":"0001-01-01T00:00:00Z","public":false,"auto_update":false,"properties":{{"os":"Ubuntu","release":"noble","variant":"default","architecture":"amd64","description":"Ubuntu noble amd64 (20261101_07:42)","serial":"20261101_0742"}}}}"#,
            fp = (i as u128).wrapping_mul(0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835),
            size = 1_000_000 + i,
        );
        if out.len() + rec.len() + tail.len() + 1 > target {
            break;
        }
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(rec.as_bytes());
        i += 1;
    }
    out.extend_from_slice(tail);
    out
}

// ----- the child: the privd half --------------------------------------------------------------------

/// Runs only when the parent re-executes this binary with `HX_PRIVD_MEASURE_CHILD` set; a plain
/// `--ignored` run of the whole binary returns at once.
#[test]
#[ignore = "the privd half of privd_memory_worst_case; run by that test"]
fn privd_memory_child() {
    let Ok(dir) = std::env::var("HX_PRIVD_MEASURE_CHILD") else {
        return;
    };
    let dir = PathBuf::from(dir);
    // Exactly what hx-privd does first (bin/hx-privd.rs): the harness fails if it does not work.
    hardening::apply().expect("mlockall(MCL_CURRENT | MCL_FUTURE) must succeed: raise ulimit -l");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("the runtime");
    rt.block_on(child_main(dir));
}

async fn child_main(dir: PathBuf) {
    use tokio::io::{AsyncBufReadExt, BufReader as TBufReader};
    let rounds_incus = env_usize("HX_MEASURE_INCUS_ROUNDS", 6);
    let incus_mode = env_or("HX_MEASURE_INCUS", "instances");
    let relay = env_or("HX_MEASURE_RELAY", "on") == "on";
    let cfg = BackupConfig {
        state_dir: dir.join("state"),
        run_dir: dir.join("run"),
        drive_socket: dir.join("drive.sock"),
        drive_cred: dir.join("creds/drive-token.cred"),
        credentials_dir: Some(dir.join("credsrt")),
        worker_binary: dir.join("worker-binary"),
        expected_owner: None,
        instance_prefix: "hx-".into(),
        agent_version: "0.0.0-measure".into(),
        timing: Timing::production(),
    };
    let desktops = ["main", "d2", "d3", "d4", "d5"];
    let env = FakeEnv::new(&desktops);
    let host = FakeHost::new(cfg.run_dir.clone());
    let jobs: Arc<Mutex<HashMap<PathBuf, hx_provision::incus::JobId>>> = Arc::default();
    {
        let jobs = jobs.clone();
        host.set_on_start(move |info: StartInfo| {
            jobs.lock().unwrap().insert(info.socket.clone(), info.job);
            println!("{MARK}START {}", info.socket.display());
        });
    }
    let runner = JobRunner::new(cfg, host.clone(), env, Arc::new(SystemMono::new()));
    let rep = runner.recover().await;
    assert!(rep.complete, "{rep:?}");
    // The parent tells the child when a fake worker has ended (the helper exits).
    let ctl = tokio::net::UnixStream::connect(dir.join("ctl.sock"))
        .await
        .expect("the control socket");
    {
        let (host, jobs) = (host.clone(), jobs.clone());
        tokio::spawn(async move {
            let mut lines = TBufReader::new(ctl).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                if let Some(p) = l.strip_prefix("EXIT ")
                    && let Some(job) = jobs.lock().unwrap().get(Path::new(p)).copied()
                {
                    host.helper_exited(job);
                }
            }
        });
    }
    let incus_client = Client::unix(dir.join("incus.sock"));
    let incus_transport = UnixTransport::new(dir.join("incus.sock"));

    // The baseline: after mlockall, with the runtime and the runner up and nothing running yet.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let base = read_status("/proc/self/status").unwrap();
    let (u0, s0) = cpu_seconds();
    println!("{MARK}BASE {}", encode_status(&base));
    // The parent starts sampling when it reads BASE; wait for its go.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let t0 = Instant::now();

    let stop_incus = Arc::new(AtomicBool::new(false));
    let incus_ok = Arc::new(AtomicU64::new(0));
    let incus_err = Arc::new(AtomicU64::new(0));
    let mut incus_tasks = Vec::new();
    if incus_mode != "off" {
        for _ in 0..INCUS_CONCURRENCY {
            let (c, t) = (incus_client.clone(), incus_transport.clone());
            let (stop, ok, err) = (stop_incus.clone(), incus_ok.clone(), incus_err.clone());
            let mode = incus_mode.clone();
            incus_tasks.push(tokio::spawn(async move {
                let mut n = 0;
                // Fixed rounds when no relay runs; with the relay, until the jobs are done.
                while !stop.load(Ordering::SeqCst) && (relay || n < rounds_incus) {
                    n += 1;
                    let r = if mode == "raw" {
                        t.send(Request {
                            method: hyper::Method::GET,
                            path: "/1.0/images?recursion=1".into(),
                            headers: Vec::new(),
                            body: Bytes::new(),
                            content_type: None,
                            timeout: Duration::from_secs(60),
                            max_response: None,
                        })
                        .await
                        .map(|r| r.body.len())
                        .map_err(|e| e.to_string())
                    } else if mode == "images" {
                        c.list_images()
                            .await
                            .map(|v| v.len())
                            .map_err(|e| e.to_string())
                    } else {
                        // The instance listing privd really uses (recovery, helper cleanup).
                        c.list_restore_targets()
                            .await
                            .map(|v| v.len())
                            .map_err(|e| e.to_string())
                    };
                    match r {
                        Ok(_) => ok.fetch_add(1, Ordering::SeqCst),
                        Err(e) => {
                            eprintln!("incus request failed: {e}");
                            err.fetch_add(1, Ordering::SeqCst)
                        }
                    };
                }
            }));
        }
    }

    let mut handles = Vec::new();
    let mut busy = String::from("not tried");
    let mut transfer = 0u64;
    let mut outcomes = Vec::new();
    if relay {
        for d in &desktops[..JOBS] {
            let req = hx_agent::privd::backup::runner::JobRequest {
                desktop_id: (*d).into(),
                spec: JobSpec::Backup(BackupParams::default()),
                repo_password: RepoPassword::HostBackupKey,
                new_key_password: None,
                takeover: false,
                folder: None,
                progress: None,
                require_recorded_snapshot: false,
                recovery_gate: false,
                key_hint: false,
                on_finish: None,
                keys_assumed: None,
            };
            handles.push(runner.start(req).await.expect("a job is admitted"));
        }
        // The fifth is refused.
        let req = hx_agent::privd::backup::runner::JobRequest {
            desktop_id: desktops[JOBS].into(),
            spec: JobSpec::Backup(BackupParams::default()),
            repo_password: RepoPassword::HostBackupKey,
            new_key_password: None,
            takeover: false,
            folder: None,
            progress: None,
            require_recorded_snapshot: false,
            recovery_gate: false,
            key_hint: false,
            on_finish: None,
            keys_assumed: None,
        };
        busy = match runner.start(req).await {
            Err(StartError::RelayBusy) => "refused RelayBusy (BUSY), slots free 0".to_string(),
            Err(e) => format!("refused with {e:?} (NOT RelayBusy)"),
            Ok(_) => "ADMITTED (a fifth job ran!)".to_string(),
        };
        assert_eq!(runner.relay_slots_free(), 0, "four jobs hold all 16 slots");
        for h in &handles {
            let out = tokio::time::timeout(Duration::from_secs(600), h.finished())
                .await
                .expect("a job did not finish in 600 s");
            transfer += out.transfer_bytes;
            outcomes.push(match &out.result {
                Ok(_) => "ok".to_string(),
                Err(f) => format!("FAILED {f:?}"),
            });
        }
    }
    if relay {
        // The jobs are done: the Incus load ends (without the relay it runs its fixed rounds).
        stop_incus.store(true, Ordering::SeqCst);
    }
    for t in incus_tasks {
        let _ = t.await;
    }
    let wall = t0.elapsed().as_secs_f64();
    let (u1, s1) = cpu_seconds();
    let end = read_status("/proc/self/status").unwrap();
    println!("{MARK}END {}", encode_status(&end));
    println!(
        "{MARK}RESULT wall={wall:.3} user={:.3} sys={:.3} transfer={transfer} incus_ok={} incus_err={} slots_free={}",
        u1 - u0,
        s1 - s0,
        incus_ok.load(Ordering::SeqCst),
        incus_err.load(Ordering::SeqCst),
        runner.relay_slots_free(),
    );
    println!("{MARK}BUSY {busy}");
    println!("{MARK}OUTCOMES {}", outcomes.join(" | ").replace('\n', " "));
}

// ----- the parent ------------------------------------------------------------------------------------

#[test]
#[ignore = "measurement (ipc.md decision 24, W5b-3): several GiB of traffic and mlock; run by hand"]
fn privd_memory_worst_case() {
    use std::os::unix::fs::PermissionsExt;
    let rounds = env_usize("HX_MEASURE_ROUNDS", 3);
    let relay = env_or("HX_MEASURE_RELAY", "on") == "on";
    let incus_mode = env_or("HX_MEASURE_INCUS", "instances");

    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().to_path_buf();
    for d in ["state", "run", "creds", "credsrt"] {
        std::fs::create_dir_all(p.join(d)).unwrap();
    }
    std::fs::set_permissions(p.join("run"), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(p.join("creds/drive-token.cred"), b"sealed-fake").unwrap();
    std::fs::write(p.join("credsrt/backup-key"), KEY).unwrap();
    std::fs::set_permissions(
        p.join("credsrt/backup-key"),
        std::fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    std::fs::write(p.join("worker-binary"), b"\x7fELF-fake-worker").unwrap();

    // Control socket: the child connects and is told when a helper (fake worker) has ended.
    let ctl_listener = UnixListener::bind(p.join("ctl.sock")).unwrap();
    // The fake Drive helper: a thread pair per connection, an object of READ_LEN to download.
    let object = Arc::new(vec![0x5au8; READ_LEN]);
    let drive_listener = UnixListener::bind(p.join("drive.sock")).unwrap();
    {
        let object = object.clone();
        std::thread::spawn(move || {
            for c in drive_listener.incoming() {
                let Ok(c) = c else { return };
                let o = object.clone();
                std::thread::spawn(move || serve_drive(c, o));
            }
        });
    }
    // The fake Incus.
    let listing = Arc::new(if incus_mode == "images" {
        image_listing(incus_body())
    } else {
        instance_listing(incus_body())
    });
    assert!(listing.len() <= hx_provision::incus::MAX_BODY);
    let incus_listener = UnixListener::bind(p.join("incus.sock")).unwrap();
    {
        let gate = Arc::new(Gate {
            arrived: Mutex::new(0),
            cv: Condvar::new(),
        });
        let listing = listing.clone();
        std::thread::spawn(move || {
            for c in incus_listener.incoming() {
                let Ok(c) = c else { return };
                let (l, g) = (listing.clone(), gate.clone());
                std::thread::spawn(move || serve_incus(c, l, g, INCUS_CONCURRENCY));
            }
        });
    }
    // Four distinct 72 MiB bodies, shared by every worker (ids are their SHA-256, as the relay checks).
    let bodies: Vec<Arc<Vec<u8>>> = (0..WRITES)
        .map(|k| Arc::new(backup_common::body(WRITE_LEN, 17 + k as u8)))
        .collect();

    // Start the measured process: this same binary, the child test only.
    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new(exe)
        .args([
            "--exact",
            "privd_memory_child",
            "--ignored",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env("HX_PRIVD_MEASURE_CHILD", &p)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn the measured process");
    let pid = child.id();
    let (ctl_conn, _) = ctl_listener.accept().expect("the child connects");
    let ctl_conn = Arc::new(Mutex::new(ctl_conn));

    // Sampler: /proc/<pid>/status every 10 ms from BASE to END.
    let sampling = Arc::new(AtomicBool::new(false));
    let sampler_stop = Arc::new(AtomicBool::new(false));
    let peaks = Arc::new(Mutex::new(Status::default()));
    let samples = Arc::new(AtomicU64::new(0));
    let sampler = {
        let (sampling, stop, peaks, samples) = (
            sampling.clone(),
            sampler_stop.clone(),
            peaks.clone(),
            samples.clone(),
        );
        std::thread::spawn(move || {
            let path = format!("/proc/{pid}/status");
            while !stop.load(Ordering::SeqCst) {
                if sampling.load(Ordering::SeqCst)
                    && let Some(s) = read_status(&path)
                {
                    let mut pk = peaks.lock().unwrap();
                    pk.vm_rss_kb = pk.vm_rss_kb.max(s.vm_rss_kb);
                    pk.vm_hwm_kb = pk.vm_hwm_kb.max(s.vm_hwm_kb);
                    pk.vm_lck_kb = pk.vm_lck_kb.max(s.vm_lck_kb);
                    pk.vm_size_kb = pk.vm_size_kb.max(s.vm_size_kb);
                    pk.threads = pk.threads.max(s.threads);
                    samples.fetch_add(1, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        })
    };

    let stats = Arc::new(WorkerStats {
        up: AtomicU64::new(0),
        down: AtomicU64::new(0),
    });
    let mut workers = Vec::new();
    let mut kv: HashMap<&str, String> = HashMap::new();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    for line in stdout.lines() {
        let line = line.unwrap();
        // libtest prints `test name ... ` on the same line as the first output of a test.
        let Some(at) = line.find(MARK) else {
            eprintln!("[child] {line}");
            continue;
        };
        let rest = &line[at + MARK.len()..];
        let (tag, body) = rest.split_once(' ').unwrap_or((rest, ""));
        match tag {
            "START" => {
                let socket = PathBuf::from(body);
                let (bodies, stats, ctl) = (bodies.clone(), stats.clone(), ctl_conn.clone());
                workers.push(std::thread::spawn(move || {
                    run_worker(&socket, &bodies, rounds, &stats);
                    let mut c = ctl.lock().unwrap();
                    let _ = writeln!(c, "EXIT {}", socket.display());
                }));
            }
            "BASE" => {
                sampling.store(true, Ordering::SeqCst);
                kv.insert("base", body.to_string());
            }
            "END" => {
                sampling.store(false, Ordering::SeqCst);
                kv.insert("end", body.to_string());
            }
            "RESULT" => {
                kv.insert("result", body.to_string());
            }
            "BUSY" => {
                kv.insert("busy", body.to_string());
            }
            "OUTCOMES" => {
                kv.insert("outcomes", body.to_string());
            }
            _ => eprintln!("[child] {line}"),
        }
    }
    let status = child.wait().unwrap();
    sampler_stop.store(true, Ordering::SeqCst);
    sampler.join().unwrap();
    for w in workers {
        w.join().unwrap();
    }
    assert!(
        status.success(),
        "the measured process failed ({status}); see its output above"
    );

    let base = status_from_kv(&decode_kv(&kv["base"]));
    let end = status_from_kv(&decode_kv(&kv["end"]));
    let res = decode_kv(&kv["result"]);
    let pk = *peaks.lock().unwrap();
    let f = |k: &str| -> f64 { res[k].parse().unwrap_or(0.0) };
    let transfer = res["transfer"].parse::<u64>().unwrap_or(0);
    let up = stats.up.load(Ordering::Relaxed);
    let down = stats.down.load(Ordering::Relaxed);
    let cpu = f("user") + f("sys");
    let relayed_gib = transfer as f64 / GIB;
    println!("\n==== privd memory measurement (ipc.md decision 24) ====");
    println!(
        "config: relay={relay} incus={incus_mode} rounds={rounds} jobs={JOBS} writes/job={} of {} MiB, reads/job={} of {} MiB",
        rounds * WRITES,
        WRITE_LEN / MIB,
        rounds * WRITES,
        READ_LEN / MIB
    );
    println!(
        "baseline after mlockall (before work): VmRSS {:.1} MiB, VmLck {:.1} MiB, VmHWM {:.1} MiB, VmSize {:.1} MiB, Threads {}",
        mib(base.vm_rss_kb),
        mib(base.vm_lck_kb),
        mib(base.vm_hwm_kb),
        mib(base.vm_size_kb),
        base.threads
    );
    println!(
        "peak sampled every 10 ms ({} samples): VmRSS {:.1} MiB, VmLck {:.1} MiB, VmSize {:.1} MiB, Threads {}",
        samples.load(Ordering::Relaxed),
        mib(pk.vm_rss_kb),
        mib(pk.vm_lck_kb),
        mib(pk.vm_size_kb),
        pk.threads
    );
    println!(
        "kernel VmHWM at the end: {:.1} MiB (VmRSS then {:.1} MiB, VmLck {:.1} MiB)",
        mib(end.vm_hwm_kb),
        mib(end.vm_rss_kb),
        mib(end.vm_lck_kb)
    );
    println!(
        "growth over the baseline: VmHWM +{:.1} MiB, peak VmLck +{:.1} MiB",
        mib(end.vm_hwm_kb.saturating_sub(base.vm_hwm_kb)),
        mib(pk.vm_lck_kb.saturating_sub(base.vm_lck_kb))
    );
    println!(
        "relayed by privd (JobOutcome.transfer_bytes): {:.3} GiB; workers sent {:.3} GiB, received {:.3} GiB",
        relayed_gib,
        up as f64 / GIB,
        down as f64 / GIB
    );
    println!(
        "wall {:.2} s; CPU user {:.2} s + sys {:.2} s = {:.2} s{}",
        f("wall"),
        f("user"),
        f("sys"),
        cpu,
        if relayed_gib > 0.0 && incus_mode == "off" {
            format!(
                "; relay CPU {:.3} s per GiB relayed, throughput {:.1} MiB/s",
                cpu / relayed_gib,
                transfer as f64 / MIB as f64 / f("wall")
            )
        } else {
            "; (CPU includes the Incus load: use HX_MEASURE_INCUS=off for the relay's CPU per GiB)"
                .to_string()
        }
    );
    println!(
        "incus requests: {} ok, {} failed; fifth job: {}; relay slots free at the end: {}",
        res["incus_ok"], res["incus_err"], kv["busy"], res["slots_free"]
    );
    println!("job outcomes: {}", kv["outcomes"]);
    println!("==== end ====");

    // The harness is a measurement, but a broken run must not be reported as one.
    assert!(
        base.vm_lck_kb > 0,
        "mlockall did not lock anything (VmLck 0)"
    );
    assert_eq!(res["incus_err"], "0", "an Incus request failed");
    if relay {
        assert!(kv["busy"].contains("RelayBusy"), "{}", kv["busy"]);
        assert!(
            !kv["outcomes"].contains("FAILED"),
            "a job failed: {}",
            kv["outcomes"]
        );
        assert_eq!(res["slots_free"], "16");
    }
}
