// SPDX-FileCopyrightText: © 2026 TEC <contact@tecosaur.net>
// SPDX-License-Identifier: MPL-2.0

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const platform = @import("platform/main.zig");
const protocol = @import("protocol.zig");
const config = @import("config.zig");
const args = @import("args.zig");
const peek = @import("peek.zig");
const logring = @import("logring.zig");
pub const sandbox = if (builtin.target.os.tag == .linux) @import("sandbox.zig") else struct {
    pub fn envAllowed(_: []const u8) bool {
        return false;
    }
};

const BufWriter = protocol.BufWriter;

const max_recent_ppids = 32;
const daemon_env_prefix = "JULIA_DAEMON_";

// --- Activity signals ---

fn decay(dt_s: i64, half_life_s: u64) f64 {
    if (half_life_s == 0) return if (dt_s <= 0) 1 else 0;
    return std.math.exp2(-@as(f64, @floatFromInt(dt_s)) / @as(f64, @floatFromInt(half_life_s)));
}

/// `value` is the LRFU score; `srtt`/`rttvar` estimate the inter-summon
/// interval as RFC 6298 does round trips.
pub const Crf = struct {
    value: f64 = 0,
    last_update: i64 = 0,
    srtt: f64 = 0, // seconds; 0 until the second summon
    rttvar: f64 = 0,

    pub fn summon(self: *Crf, now: i64, half_life_s: u64) void {
        const gap = now - self.last_update;
        if (self.value > 0 and gap > 0) {
            const g: f64 = @floatFromInt(gap);
            if (self.srtt == 0) {
                self.srtt = g;
                self.rttvar = g / 2;
            } else {
                self.rttvar = 0.75 * self.rttvar + 0.25 * @abs(self.srtt - g);
                self.srtt = 0.875 * self.srtt + 0.125 * g;
            }
        }
        self.value = 1 + self.value * decay(gap, half_life_s);
        self.last_update = now;
    }

    /// RFC 6298's RTO.
    pub fn intervalBudget(self: *const Crf) f64 {
        return self.srtt + 4 * self.rttvar;
    }

    pub fn read(self: *const Crf, now: i64, half_life_s: u64) f64 {
        return self.value * decay(now - self.last_update, half_life_s);
    }

    /// Into [0,1), comparable with occupancy; monotone, so ranking is kept.
    pub fn normalize(value: f64) f64 {
        return value / (value + 2.0);
    }
};

/// PELT-style decayed busy-fraction; folding is exact, as the EWMA composes.
pub const Occupancy = struct {
    value: f64 = 0,
    last_update: i64 = 0,
    busy: bool = false,

    fn fold(self: *Occupancy, now: i64, half_life_s: u64) void {
        const dt = now - self.last_update;
        if (dt <= 0) return;
        const d = decay(dt, half_life_s);
        self.value = (if (self.busy) 1 - d else 0) + self.value * d;
        self.last_update = now;
    }

    pub fn attach(self: *Occupancy, now: i64, half_life_s: u64) void {
        self.fold(now, half_life_s);
        self.busy = true;
    }

    pub fn detach(self: *Occupancy, now: i64, half_life_s: u64) void {
        self.fold(now, half_life_s);
        self.busy = false;
    }

    pub fn read(self: *const Occupancy, now: i64, half_life_s: u64) f64 {
        const d = decay(now - self.last_update, half_life_s);
        return (if (self.busy) 1 - d else 0) + self.value * d;
    }
};

/// The fast signal ranks under pressure; the slow one scales the idle-cull budget.
pub const Occupancies = struct {
    fast: Occupancy = .{},
    slow: Occupancy = .{},

    pub fn attach(self: *Occupancies, now: i64, fast_hl: u64, slow_hl: u64) void {
        self.fast.attach(now, fast_hl);
        self.slow.attach(now, slow_hl);
    }

    pub fn detach(self: *Occupancies, now: i64, fast_hl: u64, slow_hl: u64) void {
        self.fast.detach(now, fast_hl);
        self.slow.detach(now, slow_hl);
    }
};

/// Busy cores, as an EWMA over real elapsed time.
pub const CpuMeter = struct {
    util: f64 = 0,
    last_cpu_s: f64 = 0,
    last_ns: i64 = 0,
    primed: bool = false,

    // A null `half_life_s` sets util to the raw rate since the last reading.
    pub fn update(self: *CpuMeter, now_ns: i64, cpu_s: f64, half_life_s: ?f64) void {
        const dt = @as(f64, @floatFromInt(now_ns - self.last_ns)) / 1_000_000_000.0;
        if (self.primed and dt > 0) {
            const rate = @max(0, cpu_s - self.last_cpu_s) / dt;
            self.util = if (half_life_s) |h| blk: {
                const d = std.math.exp2(-dt / h);
                break :blk rate * (1 - d) + self.util * d;
            } else rate;
        }
        self.last_cpu_s = cpu_s;
        self.last_ns = now_ns;
        self.primed = true;
    }
};

pub const Worker = struct {
    allocator: Allocator,
    id: u32,
    process: std.process.Child,
    socket: posix.socket_t,
    project: ?[]const u8,
    julia: Julia,
    julia_version: ?[3]u8 = null,
    threads: args.Threads,
    session_label: ?[]const u8,
    /// Kept by `--pin`: the label never expires, so nothing else claims or culls it.
    session_pinned: bool = false,
    /// Whether a `--session` client has run here: its `Main` outlives it.
    hosts_session: bool = false,
    created_at: i64,
    /// As its spawn began, from the environment then (ns, awake clock).
    spawned_ns: i64,
    last_active: i64,
    last_pinged: i64,
    ping_pending: bool = false,
    /// A client's interrupt sent, its reading not yet acknowledged.
    interrupt_unread: bool = false,
    /// Set once an unanswered ping has been met with `forceInterrupt`.
    unresponsive_interrupted: bool = false,
    /// Echoed in the pong, which tells a late pong for an earlier ping from this one's.
    ping_seq: u8 = 0,
    active_clients: u32, // as the worker counts them, watchers included
    watchers: u32 = 0,
    occupancy: Occupancies = .{},
    cpu: CpuMeter = .{},
    mem: u64 = 0, // bytes: RSS on Linux, phys_footprint on macOS
    mem_at: i64 = 0, // seconds
    launch: LaunchKind = .direct,
    interactive: bool = false,
    origin: ?Io.net.IpAddress = null, // the remote host it was started for, port zeroed
    pidfd: ?posix.fd_t = null, // for a client-spawned worker, which is not our child
    recent_ppids: [max_recent_ppids]u32 = @splat(0),
    recent_ppids_next: usize = 0,
    stderr_scan: peek.Scanner = .{}, // for the stacks a snapshot writes there
    recent: logring.LogRing = .{}, // its stderr and our lines about it, for the live view
    io: ?Io = null, // for `recent`'s clock, and replies' deadlines
    /// How long a reply may take in all: a sandboxed worker runs a remote
    /// client's code, and must not hold the conductor by trickling one out.
    reply_timeout_ms: u32 = 5000,

    pub const Julia = union(enum) {
        default,
        channel: []const u8,
        executable: []const u8,

        pub fn name(self: Julia) ?[]const u8 {
            return switch (self) {
                .default => null,
                .channel, .executable => |text| text,
            };
        }

        pub fn eql(a: Julia, b: Julia) bool {
            if (std.meta.activeTag(a) != std.meta.activeTag(b)) return false;
            return a == .default or std.mem.eql(u8, a.name().?, b.name().?);
        }

        pub fn dupe(self: Julia, allocator: Allocator) !Julia {
            return switch (self) {
                .default => .default,
                .channel => |ch| .{ .channel = try allocator.dupe(u8, ch) },
                .executable => |exe| .{ .executable = try allocator.dupe(u8, exe) },
            };
        }

        pub fn free(self: Julia, allocator: Allocator) void {
            if (self.name()) |text| allocator.free(text);
        }
    };

    pub const Launch = union(enum) {
        direct,
        sandboxed: struct {
            environ: *const std.process.Environ.Map,
            ro_binds: []const []const u8,
            rw_binds: []const []const u8,
        },
        /// Started by the client, in a mount namespace we cannot see into.
        client: struct { socket: posix.socket_t, environ: *const std.process.Environ.Map, ns: u64 },
    };
    pub const LaunchKind = std.meta.Tag(Launch);

    pub fn begin(
        allocator: Allocator,
        io: Io,
        cfg: *const config.Config,
        id: u32,
        julia: Julia,
        threads: args.Threads,
        interactive: bool,
        launch: Launch,
        /// The conductor's own, which a direct worker inherits.
        environ_map: *const std.process.Environ.Map,
    ) !Spawn {
        var subdir_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const socket_dir = try socketDir(&subdir_buf, cfg.socket_dir, launch, id);
        if (launch == .sandboxed) Io.Dir.createDirAbsolute(io, socket_dir, .default_dir) catch {};
        var setup = try protocol.createListener(io, .local, socket_dir, "wsetup.sock", "");
        errdefer setup.close(io);
        if (julia == .executable and launch != .direct) return error.ExecutableRefused;
        const julia_copy = try julia.dupe(allocator);
        errdefer julia_copy.free(allocator);
        const julia_channel = if (julia == .channel) julia.channel else null;
        // The worker takes a TCP address only in full, so it needn't parse ours.
        var address_buf: [protocol.max_socket_path + 16]u8 = undefined;
        const conductor_address = if (cfg.transport == .tcp) blk: {
            const target = try protocol.splitHostPort(cfg.socket_path);
            const bracketed = std.mem.findScalar(u8, target.host, ':') != null;
            break :blk std.mem.print(&address_buf, "tcp://{s}{s}{s}:{d}", .{
                if (bracketed) "[" else "", target.host, if (bracketed) "]" else "", target.port,
            }) catch return error.PathTooLong;
        } else cfg.socket_path;
        const eval_expr = try allocator.print(
            "using DaemonWorker; DaemonWorker.runworker({f}, {f}, {d})",
            .{ juliaString(setup.addr()), juliaString(conductor_address), id },
        );
        defer allocator.free(eval_expr);
        // Passed after worker_args so a client's request wins.
        const threads_arg: ?[]const u8 = if (try args.renderThreads(allocator, threads)) |v| blk: {
            defer allocator.free(v);
            break :blk try allocator.print("--threads={s}", .{v});
        } else null;
        defer if (threads_arg) |a| allocator.free(a);
        const environ: ?*const std.process.Environ.Map = switch (launch) {
            .direct => null,
            .sandboxed => |s| s.environ,
            .client => |c| c.environ,
        };
        // Raw execve (sandbox, client spawn) needs an absolute path.
        const bare = std.mem.findScalar(u8, cfg.worker_executable, '/') == null;
        var resolve_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const resolved: ?[]const u8 = if (!bare) cfg.worker_executable else if (environ) |env|
            (if (env.get("PATH")) |p| findOnPath(io, p, cfg.worker_executable, &resolve_buf) else null)
        else
            null;
        const child: std.process.Child = switch (launch) {
            .sandboxed => |s| if (comptime builtin.target.os.tag != .linux) return error.SandboxUnsupported else blk: {
                const exe_path = resolved orelse cfg.worker_executable;
                var ro_binds: [8][]const u8 = undefined;
                const n_ro = 1 + s.ro_binds.len;
                if (n_ro > ro_binds.len) {
                    std.debug.print("Worker: too many ro binds ({d}), max {d}\n", .{ n_ro, ro_binds.len });
                    return error.TooManyBinds;
                }
                ro_binds[0] = cfg.worker_project;
                @memcpy(ro_binds[1..n_ro], s.ro_binds);
                const sandbox_cfg = sandbox.SandboxConfig{
                    .julia_executable = exe_path,
                    .julia_channel = julia_channel,
                    .threads_arg = threads_arg,
                    .worker_project = cfg.worker_project,
                    .worker_args = cfg.worker_args,
                    .eval_expr = eval_expr,
                    .host_environ = s.environ,
                    .setup_socket_path = setup.addr(),
                    .conductor_socket_path = if (cfg.transport == .local) cfg.socket_path else "",
                    .worker_id = id,
                    .host_home = cfg.host_home,
                    .depot_env = s.environ.get("JULIA_DEPOT_PATH"),
                    .extra_ro_binds = ro_binds[0..n_ro],
                    .extra_rw_binds = s.rw_binds,
                    .max_memory = cfg.sandbox_max_memory,
                    .max_cpu = cfg.sandbox_max_cpu,
                    .hide_secrets = cfg.sandbox_hide_secrets,
                };
                std.debug.print("Spawning sandboxed worker\n", .{});
                const sandbox_pid = try sandbox.spawnSandboxed(allocator, &sandbox_cfg);
                // Child 1, the waiter: killing it ends the whole sandbox.
                break :blk .{ .id = sandbox_pid, .thread_handle = {}, .stdin = null, .stdout = null, .stderr = null, .request_resource_usage_statistics = false };
            },
            .direct, .client => blk: {
                var argv: std.ArrayList([]const u8) = .empty;
                defer argv.deinit(allocator);
                try argv.append(allocator, if (launch == .client) resolved orelse {
                    std.debug.print("Worker {d}: cannot resolve '{s}' on the daemon's PATH to name it to the client's sandbox; set JULIA_DAEMON_WORKER_EXECUTABLE to an absolute path\n", .{ id, cfg.worker_executable });
                    return error.ExecutableNotFound;
                } else if (julia == .executable) julia.executable else cfg.worker_executable);
                if (julia_channel) |ch| try argv.append(allocator, ch);
                const project_arg: ?[]const u8 = if (cfg.worker_project.len > 0)
                    try allocator.print("--project={s}", .{cfg.worker_project})
                else
                    null;
                defer if (project_arg) |p| allocator.free(p);
                if (project_arg) |p| try argv.append(allocator, p);
                {
                    // Args containing spaces are not supported.
                    var it = std.mem.tokenizeScalar(u8, cfg.worker_args, ' ');
                    while (it.next()) |arg| try argv.append(allocator, arg);
                }
                if (threads_arg) |a| try argv.append(allocator, a);
                if (interactive) try argv.append(allocator, "-i");
                try argv.append(allocator, "--eval");
                try argv.append(allocator, eval_expr);
                break :blk switch (launch) {
                    .client => |c| handed: {
                        try sendSpawnRequest(c.socket, argv.items, c.environ);
                        break :handed platform.no_child;
                    },
                    else => try platform.spawnWorker(io, argv.items, environ_map),
                };
            },
        };
        const now = Io.Clock.now(.awake, io).toSeconds();
        return .{
            .worker = .{
                .allocator = allocator,
                .id = id,
                .process = child,
                .socket = platform.no_socket,
                .project = null,
                .julia = julia_copy,
                .threads = threads,
                .session_label = null,
                .created_at = now,
                .spawned_ns = @intCast(Io.Clock.now(.awake, io).nanoseconds),
                .last_active = now,
                .last_pinged = now,
                .active_clients = 0,
                .launch = launch,
                .interactive = interactive,
                .io = io,
            },
            .client_ns = if (launch == .client) launch.client.ns else null,
            .listener = setup,
            .deadline = now + @as(i64, @intCast(cfg.spawn_timeout)),
        };
    }

    /// DaemonWorker needs only stdlibs, so its project's manifest can only go stale.
    pub fn removeManifests(io: Io, project: []const u8) void {
        var dir = Io.Dir.cwd().openDir(io, project, .{ .iterate = true }) catch return;
        defer dir.close(io);
        var iter = dir.iterate();
        while (iter.next(io) catch null) |entry| {
            const name = std.mem.cutPrefix(u8, entry.name, "Julia") orelse entry.name;
            if (!std.mem.startsWith(u8, name, "Manifest") or !std.mem.endsWith(u8, name, ".toml")) continue;
            if (deleteFromReadOnly(io, dir, entry.name)) {
                std.debug.print("Removed {s} from the worker project {s}: DaemonWorker loads without one, and a stale one breaks it\n", .{ entry.name, project });
            } else |err| {
                std.debug.print("Warning: could not remove {s} from the worker project {s} ({}); if workers fail to precompile DaemonWorker, remove it by hand\n", .{ entry.name, project, err });
            }
        }
    }

    /// An installed worker project is read-only.
    fn deleteFromReadOnly(io: Io, dir: Io.Dir, name: []const u8) !void {
        dir.deleteFile(io, name) catch |err| {
            if (!@hasDecl(Io.Dir.Permissions, "toMode")) return err;
            const permissions = (try dir.stat(io)).permissions;
            try dir.setPermissions(io, .fromMode(permissions.toMode() | 0o200));
            defer dir.setPermissions(io, permissions) catch {};
            try dir.deleteFile(io, name);
        };
    }

    /// Escapes `"`, `\` and `$` for embedding in `--eval` source.
    fn juliaString(bytes: []const u8) std.fmt.Alt([]const u8, formatJuliaString) {
        return .{ .data = bytes };
    }
    fn formatJuliaString(bytes: []const u8, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.writeByte('"');
        for (bytes) |b| {
            if (b == '"' or b == '\\' or b == '$') try w.writeByte('\\');
            try w.writeByte(b);
        }
        try w.writeByte('"');
    }

    /// A launched worker not yet connected. The deadline is fixed at launch, so
    /// dropped connections cannot extend it.
    pub const Spawn = struct {
        worker: Worker, // socket, pidfd and a client launch's pid arrive with the connection
        client_ns: ?u64,
        listener: protocol.Listener,
        deadline: i64,

        pub fn listenerFd(self: *const Spawn) posix.socket_t {
            return self.listener.fd();
        }

        /// Null when nothing was waiting or an unexpected process connected:
        /// anything reaching the runtime directory could pose as the worker.
        /// The worker returned takes over what `self.worker` owns, but not
        /// the listener; it is sent `key`, to give with its notifications.
        pub fn accept(self: *Spawn, io: Io, cfg: *const config.Config, key: u64) !?Worker {
            const socket = (try self.listener.acceptTimeout(io, 0)) orelse return null;
            const w = &self.worker;
            if (!isExpectedWorker(socket, w.launch, self.client_ns, w.process.id)) {
                w.log("dropped a setup connection from an unexpected process", .{});
                platform.close(socket);
                return null;
            }
            errdefer platform.close(socket);
            // Not our child: only a pidfd taken now survives pid reuse.
            if (w.launch == .client) {
                w.process.id = platform.peerPid(socket) orelse {
                    w.log("no peer credentials on the setup connection, so the client-spawned worker cannot be tracked", .{});
                    return error.UnknownWorkerPid;
                };
                w.pidfd = platform.pidfdOpen(w.process.id.?) orelse {
                    w.log("pidfd_open failed for pid {d}; client-spawned workers need Linux 5.3+", .{platform.pidNumber(w.process.id.?)});
                    return error.PidfdUnsupported;
                };
            }
            w.reply_timeout_ms = @intCast(cfg.ping_timeout * 1000);
            var hello: [12]u8 = undefined;
            std.mem.writeInt(u32, hello[0..4], protocol.worker.magic, .little);
            std.mem.writeInt(u64, hello[4..12], key, .little);
            platform.write(socket, &hello);
            w.socket = socket;
            w.created_at = Io.Clock.now(.awake, io).toSeconds();
            w.last_active = w.created_at;
            w.last_pinged = w.created_at;
            const connected = w.*;
            self.worker.julia = .default; // moved into `connected`
            return connected;
        }

        /// A client-launched worker is not our child; its client's socket turning
        /// readable signals failure instead.
        pub fn check(self: *Spawn, io: Io, cfg: *const config.Config) !void {
            if (platform.timeSeconds(io) >= self.deadline) {
                self.worker.log("no connection from the new worker within {d}s (JULIA_DAEMON_SPAWN_TIMEOUT)", .{cfg.spawn_timeout});
                return error.WorkerSpawnTimeout;
            }
            if (self.worker.process.id) |pid| if (platform.reapIfExited(pid)) {
                self.worker.process.id = null; // reaped; the pid may be reused
                self.worker.log("process exited before connecting; its output is above", .{});
                return error.WorkerExitedEarly;
            };
        }

        pub fn abandon(self: *Spawn, io: Io) void {
            if (self.worker.launch != .client) if (self.worker.process.id) |pid| {
                // Precompilation runs in processes of its own.
                self.worker.signalGroup(platform.SIG.KILL);
                // A nonblocking reap would race the kill, and its stderr is read to EOF next.
                platform.waitForExit(pid);
            };
            platform.dumpChildStderr(io, self.worker.allocator, &self.worker.process, self.worker.id);
            platform.releaseChild(&self.worker.process);
            self.listener.close(io);
            self.worker.julia.free(self.worker.allocator);
        }
    };

    fn sendSpawnRequest(client_socket: posix.socket_t, argv: []const []const u8, environ: *const std.process.Environ.Map) !void {
        var buf: [4096]u8 = undefined;
        var w = protocol.BufWriter{ .buf = &buf };
        var needed: usize = 5;
        var nenv: u16 = 0;
        for (argv) |arg| needed += 2 + arg.len;
        var it = environ.iterator();
        while (it.next()) |e| if (std.mem.startsWith(u8, e.key_ptr.*, daemon_env_prefix)) {
            needed += 3 + e.key_ptr.len + e.value_ptr.len;
            nenv += 1;
        };
        if (needed > buf.len) return error.SpawnRequestTooLong;
        w.writeInt(u8, protocol.client.spawn_request);
        w.writeInt(u16, @intCast(argv.len));
        for (argv) |arg| w.writeLenPrefixed(u16, arg);
        w.writeInt(u16, nenv);
        it = environ.iterator();
        while (it.next()) |e| if (std.mem.startsWith(u8, e.key_ptr.*, daemon_env_prefix)) {
            w.writeInt(u16, @intCast(e.key_ptr.len + 1 + e.value_ptr.len));
            w.writeSlice(e.key_ptr.*);
            w.writeSlice("=");
            w.writeSlice(e.value_ptr.*);
        };
        platform.write(client_socket, w.written());
    }

    fn isExpectedWorker(socket: posix.socket_t, kind: LaunchKind, client_ns: ?u64, child_pid: ?posix.pid_t) bool {
        const peer = platform.peerPid(socket) orelse return true;
        return switch (kind) {
            .direct, .sandboxed => peer == child_pid or platform.parentPid(peer) == child_pid,
            .client => platform.peerMountNs(socket) == client_ns,
        };
    }

    /// Reaps a child of ours as a side effect, forgetting its pid, which may
    /// be reused.
    pub fn exited(self: *Worker) bool {
        if (self.pidfd) |fd| return platform.pidfdExited(fd);
        const pid = self.process.id orelse return true;
        if (!platform.reapIfExited(pid)) return false;
        // Windows' is a handle, which `deinit` closes.
        if (builtin.target.os.tag != .windows) self.process.id = null;
        return true;
    }

    /// The process group a direct worker leads, which the processes its
    /// clients' code starts join; null once it is reaped.
    pub fn processGroup(self: *const Worker) ?posix.pid_t {
        if (self.launch != .direct) return null;
        return self.process.id;
    }

    /// `signal`, to the worker's process group too.
    pub fn signalGroup(self: *const Worker, sig: platform.SIG) void {
        if (self.processGroup()) |group| if (platform.killGroup(group, sig)) return;
        self.signal(sig);
    }

    /// Null once a pidfd-backed worker has exited: its pid may be reused.
    pub fn livePid(self: *const Worker) ?posix.pid_t {
        if (self.pidfd) |fd| if (platform.pidfdExited(fd)) return null;
        return self.process.id;
    }

    /// Through the pidfd where held: a pid init reaps can be recycled unnoticed.
    pub fn signal(self: *const Worker, sig: platform.SIG) void {
        if (self.pidfd) |fd| {
            _ = platform.pidfdSignal(fd, sig);
        } else if (self.process.id) |pid| {
            _ = platform.kill(pid, sig);
        }
    }

    /// Waits to reap a child of ours: only where one stuck dying may hold us up.
    pub fn killAndReap(self: *const Worker) void {
        self.signalGroup(platform.SIG.KILL);
        if (self.pidfd == null) if (self.process.id) |pid| platform.waitForExit(pid);
    }

    /// For session affinity; 0 marks an empty slot.
    pub fn recordPpid(self: *Worker, ppid: u32, max_history: u32) void {
        const cap = if (max_history == 0) max_recent_ppids else @min(max_history, max_recent_ppids);
        self.recent_ppids[self.recent_ppids_next] = ppid;
        self.recent_ppids_next = (self.recent_ppids_next + 1) % cap;
    }

    pub fn deinit(self: *Worker) void {
        if (self.project) |p| self.allocator.free(p);
        self.julia.free(self.allocator);
        if (self.session_label) |l| self.allocator.free(l);
        if (self.pidfd) |fd| platform.close(fd);
        platform.releaseChild(&self.process);
        platform.close(self.socket);
        self.stderr_scan.deinit(self.allocator);
        self.recent.deinit(self.allocator);
    }

    /// A line of the conductor's log about this worker, prefixed as ours
    /// are, and kept among its `recent` lines.
    pub fn log(self: *Worker, comptime fmt: []const u8, fmt_args: anytype) void {
        std.debug.print("Worker {d}: " ++ fmt ++ "\n", .{self.id} ++ fmt_args);
        var buf: [512]u8 = undefined;
        var w: Io.Writer = .fixed(&buf);
        w.print(fmt, fmt_args) catch {};
        self.recent.add(self.allocator, self.clockSeconds(), .conductor, w.buffered());
    }

    /// Its stderr, passed on to ours, and kept among its `recent` lines.
    pub fn noteStderr(self: *Worker, bytes: []const u8) void {
        self.recent.feed(self.allocator, self.clockSeconds(), bytes);
    }

    fn clockSeconds(self: *const Worker) i64 {
        return if (self.io) |io| Io.Clock.now(.awake, io).toSeconds() else 0;
    }

    /// The pipe the conductor drains, where it holds the worker's stderr.
    pub fn stderrFd(self: *const Worker) ?posix.fd_t {
        return if (self.process.stderr) |f| f.handle else null;
    }

    /// Where Julia takes no signal for a profile: it samples, then reports.
    pub fn startPeek(self: *Worker) void {
        self.writeHeader(.start_peek, 0);
    }

    fn writeHeader(self: *Worker, msg_type: protocol.worker.MessageType, payload_len: usize) void {
        var buf: [protocol.worker.header_size]u8 = undefined;
        buf[0] = @intFromEnum(msg_type);
        std.mem.writeInt(u32, buf[1..5], @intCast(payload_len), .little);
        platform.write(self.socket, &buf);
    }

    /// A message whose payload is a string.
    fn writeString(self: *Worker, msg_type: protocol.worker.MessageType, string: []const u8) void {
        self.writeHeader(msg_type, 4 + string.len);
        var len_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_buf, @intCast(string.len), .little);
        platform.write(self.socket, &len_buf);
        platform.write(self.socket, string);
    }

    const Header = struct {
        msg_type: protocol.worker.MessageType,
        payload_len: u32,
        raw: [protocol.worker.header_size]u8,
    };

    fn readHeader(self: *Worker) !Header {
        var buf: [protocol.worker.header_size]u8 = undefined;
        try self.readAll(&buf);
        return .{
            .msg_type = std.enums.fromInt(protocol.worker.MessageType, buf[0]) orelse return error.UnexpectedResponse,
            .payload_len = std.mem.readInt(u32, buf[1..5], .little),
            .raw = buf,
        };
    }

    fn readAll(self: *Worker, buf: []u8) !void {
        return protocol.readExactWithin(self.io.?, self.socket, buf, self.reply_timeout_ms);
    }

    /// `what` names the request and the reply it expected.
    fn unexpectedReply(self: *Worker, comptime what: []const u8, header: Header) error{UnexpectedResponse} {
        self.log(what ++ ", got {s} ({s})", .{ @tagName(header.msg_type), &std.fmt.bytesToHex(header.raw, .lower) });
        return error.UnexpectedResponse;
    }

    /// The reply to a request, past any pong still owed for a ping whose
    /// timeout was let pass (a busy worker answers late).
    fn readReply(self: *Worker) !Header {
        while (true) {
            const header = try self.readHeader();
            if (header.msg_type != .pong) return header;
            _ = try self.readPongPayload();
        }
    }

    pub const Pong = struct { seq: u8, clients: u16, julia_version: [3]u8 };

    /// A pong, read whole within the reply timeout.
    pub fn readPong(self: *Worker) !Pong {
        const header = try self.readHeader();
        if (header.msg_type != .pong) return self.unexpectedReply("expected pong", header);
        return self.readPongPayload();
    }

    /// Past its header.
    fn readPongPayload(self: *Worker) !Pong {
        var payload: [protocol.worker.pong_size - protocol.worker.header_size]u8 = undefined;
        try self.readAll(&payload);
        const pong = Pong{ .seq = payload[0], .clients = std.mem.readInt(u16, payload[1..3], .little), .julia_version = payload[3..6].* };
        self.julia_version = pong.julia_version;
        return pong;
    }

    pub fn ping(self: *Worker) !void {
        self.sendPing();
        if ((try self.readPong()).seq != self.ping_seq) return error.UnexpectedResponse;
    }

    /// Clients in use of the worker: a watcher only reads a session's transcript.
    pub fn busyClients(self: *const Worker) u32 {
        return self.active_clients -| self.watchers;
    }

    // A busy worker's ping only reconciles counts, so it runs slower.
    const busy_ping_factor = 4;
    pub fn shouldPing(self: *const Worker, now: i64, ping_interval: u64) bool {
        if (self.ping_pending) return false;
        const interval: u64 = if (self.busyClients() == 0) ping_interval else ping_interval * busy_ping_factor;
        return now - self.last_pinged >= @as(i64, @intCast(interval));
    }

    /// Reads the pong owed for a pending ping no longer awaited, so the next
    /// read is a reply's.
    pub fn skipOwedPong(self: *Worker) void {
        _ = self.readPong() catch {};
        self.ping_pending = false;
    }

    pub fn sendPing(self: *Worker) void {
        self.ping_seq +%= 1;
        self.writeHeader(.ping, 1);
        platform.write(self.socket, &.{self.ping_seq});
    }

    /// Whether the worker answers a ping within `timeout_ms`, so its message
    /// loop is free and a request now is answered at once: `EndOfStream` if
    /// it is gone. An unanswered ping's pong comes late, and is skipped as any
    /// late pong is.
    pub fn answersWithin(self: *Worker, timeout_ms: u32) error{EndOfStream}!bool {
        self.sendPing();
        while (platform.waitReadable(self.socket, timeout_ms)) {
            const pong = self.readPong() catch |err| return if (err == error.EndOfStream) error.EndOfStream else false;
            if (pong.seq == self.ping_seq) return true;
        }
        return false;
    }

    /// Julia force-throws past a tight loop from the fifth SIGINT in quick
    /// succession (one more is sent to spare), and a signal still pending when
    /// the next is sent merges with it.
    pub fn forceInterrupt(self: *const Worker) void {
        for (0..6) |i| {
            if (i > 0) platform.sleepMs(50);
            self.signal(.INT);
        }
    }

    /// Takes ownership of `project` on success.
    pub fn setProject(self: *Worker, project: []const u8) !void {
        self.writeString(.set_project, project);
        const header = try self.readReply();
        if (header.msg_type == .err) {
            self.log("setProject got {s} ({s})", .{ @tagName(header.msg_type), &std.fmt.bytesToHex(header.raw, .lower) });
            return error.ProjectError;
        }
        if (header.msg_type != .project_ok) return self.unexpectedReply("setProject expected project_ok", header);
        self.project = project;
    }

    pub fn softExit(self: *Worker) void {
        self.writeHeader(.soft_exit, 0);
    }

    pub fn dropSession(self: *Worker, label: []const u8) void {
        self.writeString(.drop_session, label);
    }

    /// A client's Ctrl-C during `evaluation` (0 for whichever runs), which the
    /// worker throws into that evaluation itself, saying so. A SIGINT, which
    /// lands on whatever thread 0 runs, follows only while an earlier one goes
    /// unacknowledged: thread 0 too busy to read it, in a tight loop.
    pub fn interrupt(self: *Worker, id: u32, evaluation: u32) void {
        var buf: [protocol.worker.header_size + 8]u8 = undefined;
        buf[0] = @intFromEnum(protocol.worker.MessageType.cancel_client);
        std.mem.writeInt(u32, buf[1..5], 8, .little);
        std.mem.writeInt(u32, buf[5..9], id, .little);
        std.mem.writeInt(u32, buf[9..13], evaluation, .little);
        // One write, so a SIGINT can't come between the header and its payload.
        platform.write(self.socket, &buf);
        if (self.interrupt_unread) self.signal(.INT);
        self.interrupt_unread = true;
    }

    /// The worker drops clients not in `ids`; returns its count of clients
    /// still running.
    pub fn syncClients(self: *Worker, ids: []const u32) !u16 {
        self.writeHeader(.sync_clients, 2 + ids.len * 4);
        var len_buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &len_buf, @intCast(ids.len), .little);
        platform.write(self.socket, &len_buf);
        for (ids) |id| {
            var id_buf: [4]u8 = undefined;
            std.mem.writeInt(u32, &id_buf, id, .little);
            platform.write(self.socket, &id_buf);
        }
        const header = try self.readReply();
        if (header.msg_type != .ack) return self.unexpectedReply("syncClients expected ack", header);
        var count_buf: [2]u8 = undefined;
        try self.readAll(&count_buf);
        return std.mem.readInt(u16, &count_buf, .little);
    }

    /// `error.TooManyClients` when `buf` overflows: a partial list would look
    /// like exited clients.
    pub fn queryClients(self: *Worker, buf: []u32) ![]u32 {
        self.writeHeader(.query_clients, 0);
        const header = try self.readReply();
        if (header.msg_type != .clients) return self.unexpectedReply("queryClients expected clients", header);
        var count_buf: [2]u8 = undefined;
        try self.readAll(&count_buf);
        const count = std.mem.readInt(u16, &count_buf, .little);
        // Read whole even when over capacity, or the stream desyncs.
        const ids = try self.allocator.alloc(u8, @as(usize, count) * 4);
        defer self.allocator.free(ids);
        try self.readAll(ids);
        if (count > buf.len) return error.TooManyClients;
        for (buf[0..count], 0..) |*id, i| id.* = std.mem.readInt(u32, ids[i * 4 ..][0..4], .little);
        return buf[0..count];
    }

    pub const SocketPaths = struct {
        stdin: []const u8,
        stdout: []const u8,
        stderr: []const u8,
        signals: []const u8,
        /// What the paths are slices of, where they are owned.
        owned: []const u8 = &.{},

        pub fn deinit(self: SocketPaths, allocator: Allocator) void {
            allocator.free(self.owned);
        }
    };

    /// The worker's relayed paths are believed only in its own directory
    /// under `socket_dir`, the conductor's; null over TCP, where they are ports.
    pub fn runClient(
        self: *Worker,
        allocator: Allocator,
        client_info: *const ClientInfo,
        socket_dir: ?[]const u8,
    ) !SocketPaths {
        const pf_len: usize = if (client_info.programfile) |pf| 4 + pf.len else 0;
        // flags, id, key, size, cwd, the three counts, the program file's flag, port set
        var payload_size: usize = 1 + 4 + 8 + protocol.TerminalSize.encoded_len + 4 + client_info.cwd.len + 3 * 4 + 1 + pf_len + 2;
        for (client_info.env) |e| payload_size += 8 + e.key.len + e.value.len;
        var sizing = client_info.switches;
        var switch_count: u32 = 0;
        while (sizing.next()) |sw| {
            payload_size += 8 + sw.name.len + sw.value.len;
            switch_count += 1;
        }
        for (client_info.args) |arg| payload_size += 4 + arg.len;
        const send_buf = try allocator.alloc(u8, payload_size);
        defer allocator.free(send_buf);
        var w = BufWriter{ .buf = send_buf };
        w.writeInt(u8, @bitCast(protocol.worker.Flags{ .tty = client_info.tty, .color = client_info.color, .force = client_info.force, .stderr_tty = client_info.stderr_tty }));
        w.writeInt(u32, client_info.id);
        w.writeInt(u64, client_info.key);
        w.writeSlice(&client_info.size.encode());
        w.writeLenPrefixed(u32, client_info.cwd);
        w.writeInt(u32, @intCast(client_info.env.len));
        for (client_info.env) |e| {
            w.writeLenPrefixed(u32, e.key);
            w.writeLenPrefixed(u32, e.value);
        }
        w.writeInt(u32, switch_count);
        var switches = client_info.switches;
        while (switches.next()) |sw| {
            w.writeLenPrefixed(u32, sw.name);
            w.writeLenPrefixed(u32, sw.value);
        }
        if (client_info.programfile) |pf| {
            w.writeInt(u8, 1);
            w.writeLenPrefixed(u32, pf);
        } else {
            w.writeInt(u8, 0);
        }
        w.writeInt(u32, @intCast(client_info.args.len));
        for (client_info.args) |arg| {
            w.writeLenPrefixed(u32, arg);
        }
        w.writeInt(u16, client_info.port_set);
        std.debug.print("Worker {d}: sending client_run ({d} bytes)\n", .{ self.id, payload_size });
        self.writeHeader(.client_run, payload_size);
        platform.write(self.socket, send_buf);
        std.debug.print("Worker {d}: waiting for response...\n", .{self.id});
        const header = try self.readReply();
        std.debug.print("Worker {d}: got response: {s} ({d} bytes payload)\n", .{ self.id, @tagName(header.msg_type), header.payload_len });
        if (header.msg_type == .err) {
            self.log("runClient got {s} ({s})", .{ @tagName(header.msg_type), &std.fmt.bytesToHex(header.raw, .lower) });
            var err_buf: [4096]u8 = undefined;
            if (header.payload_len > 0 and header.payload_len < err_buf.len) {
                const err_payload = err_buf[0..header.payload_len];
                self.readAll(err_payload) catch return error.WorkerError;
                var r = protocol.SliceReader{ .bytes = err_payload };
                const err_code = r.int(u16) catch return error.WorkerError;
                const err_msg = r.lenPrefixed(u32) catch return error.WorkerError;
                self.log("error (code {d}): {s}", .{ err_code, err_msg });
            }
            return error.WorkerError;
        }
        if (header.msg_type != .sockets) return self.unexpectedReply("runClient expected sockets", header);
        // Its count and four paths; a sandboxed worker's length is untrusted.
        if (header.payload_len > 4 + 4 * (4 + protocol.max_socket_path)) return self.unexpectedReply("runClient expected sockets of at most four paths", header);
        const payload = try allocator.alloc(u8, header.payload_len);
        errdefer allocator.free(payload);
        try self.readAll(payload);
        var r = protocol.SliceReader{ .bytes = payload };
        self.active_clients = r.int(u32) catch return error.UnexpectedResponse;
        var own_dir_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const own_dir = if (socket_dir) |d| std.mem.trimEnd(u8, try socketDir(&own_dir_buf, d, self.launch, self.id), "/") else null;
        var paths: [4][]const u8 = undefined;
        for (&paths, 0..) |*path, i| {
            path.* = r.lenPrefixed(u32) catch return error.UnexpectedResponse;
            // An empty stdin path means the worker is at capacity.
            if (i == 0 and path.len == 0) return error.WorkerBusy;
            if (path.len > protocol.max_socket_path) return error.UnexpectedResponse;
            // A sandboxed worker could otherwise name any socket the client can reach.
            if (own_dir) |dir| {
                const name = if (path.len > dir.len and std.mem.startsWith(u8, path.*, dir) and std.Io.Dir.path.isSep(path.*[dir.len])) path.*[dir.len + 1 ..] else "";
                if (name.len == 0 or std.mem.findAny(u8, name, "/\\") != null or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) {
                    self.log("runClient expected sockets in {s}, got {s}", .{ dir, path.* });
                    return error.UnexpectedResponse;
                }
            }
        }
        return .{ .stdin = paths[0], .stdout = paths[1], .stderr = paths[2], .signals = paths[3], .owned = payload };
    }
};

/// Where a worker makes its stdio sockets, beside its setup socket: a
/// sandbox binds only a subdirectory of the conductor's `socket_dir`.
pub fn socketDir(buf: []u8, socket_dir: []const u8, launch: Worker.LaunchKind, id: u32) ![]const u8 {
    if (launch != .sandboxed) return socket_dir;
    return std.mem.print(buf, "{s}/sandbox-{d}", .{ socket_dir, id }) catch error.PathTooLong;
}

pub const ClientInfo = struct {
    tty: bool,
    color: bool,
    stderr_tty: bool = false,
    force: bool, // bypass the worker's capacity check
    size: protocol.TerminalSize = .{}, // the client's terminal's, as it started
    id: u32, // conductor-assigned
    key: u64, // which the client gives the worker on each stdio connection
    ppid: u32,
    cwd: []const u8,
    env: []const EnvVar,
    switches: args.Scanner([]const u8),
    programfile: ?[]const u8,
    args: []const []const u8,
    port_set: u16, // PortPool index, or PortPool.none when unmanaged
};

pub const EnvVar = struct {
    key: []const u8,
    value: []const u8,
};

/// Copies `env`'s keys and values; free with `freeEnv`.
pub fn dupeEnv(allocator: Allocator, env: []const EnvVar) ![]EnvVar {
    const copy = try allocator.alloc(EnvVar, env.len);
    // Empty until copied, and freeing an empty slice does nothing.
    @memset(copy, .{ .key = &.{}, .value = &.{} });
    errdefer freeEnv(allocator, copy);
    for (env, copy) |src, *dst| {
        dst.key = try allocator.dupe(u8, src.key);
        dst.value = try allocator.dupe(u8, src.value);
    }
    return copy;
}

pub fn freeEnv(allocator: Allocator, env: []const EnvVar) void {
    for (env) |e| {
        allocator.free(e.key);
        allocator.free(e.value);
    }
    allocator.free(env);
}

/// Where `name` is found on `path_env`, into `buf`.
pub fn findOnPath(io: Io, path_env: []const u8, name: []const u8, buf: []u8) ?[]const u8 {
    var dirs = std.mem.tokenizeScalar(u8, path_env, std.Io.Dir.path.delimiter);
    while (dirs.next()) |dir| {
        for ([_][]const u8{ "", ".exe" }) |suffix| {
            const candidate = std.mem.print(buf, "{s}{c}{s}{s}", .{ dir, std.Io.Dir.path.sep, name, suffix }) catch continue;
            if (std.Io.Dir.cwd().access(io, candidate, .{ .execute = true })) |_| return candidate else |_| {}
        }
    }
    return null;
}

test "a worker project's manifests are removed, read-only or not" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const names = [_][]const u8{ "Manifest.toml", "JuliaManifest.toml", "Manifest-v1.13.toml", "Project.toml", "Manifest.txt" };
    for (names) |name| try tmp.dir.writeFile(io, .{ .sub_path = name, .data = "" });
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const root = buf[0..try tmp.dir.realPath(io, &buf)];
    const permissions = (try tmp.dir.stat(io)).permissions;
    if (@hasDecl(Io.Dir.Permissions, "toMode")) try tmp.dir.setPermissions(io, .fromMode(0o555));
    Worker.removeManifests(io, root);
    for (names, [_]bool{ false, false, false, true, true }) |name, kept| {
        const found = if (tmp.dir.access(io, name, .{})) |_| true else |_| false;
        try std.testing.expectEqual(kept, found);
    }
    if (@hasDecl(Io.Dir.Permissions, "toMode")) try std.testing.expectEqual(@as(std.posix.mode_t, 0o555), (try tmp.dir.stat(io)).permissions.toMode() & 0o777);
    try tmp.dir.setPermissions(io, permissions);
    Worker.removeManifests(io, "/nonexistent/worker");
}
