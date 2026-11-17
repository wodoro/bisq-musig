package bisq;

import io.grpc.ClientInterceptor;
import io.grpc.Metadata;
import io.grpc.stub.MetadataUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Starts and stops a {@code musigd} process with a throwaway BMP wallet, for integration tests
 * that need a real wallet backed by a real chain.
 *
 * <p>The binary is located via the {@code musigd.bin} system property, falling back to
 * {@code target/debug/musigd} relative to the workspace root. Build it first with
 * {@code cargo build --bin musigd}.
 *
 * <p>musigd checks a per-launch token on every call; channels to it must carry
 * {@link #authInterceptor()}.
 */
public class MusigdProcess implements AutoCloseable {
    private static final long STARTUP_TIMEOUT_MS = 60_000;

    private final Process process;
    private final Path walletDir;
    /** Whether we created {@code walletDir} ourselves and so should delete it on close. */
    private final boolean ownsWalletDir;
    private final Path logFile;
    /**
     * musigd's --data-dir, which holds its lock and cookie files. musigd creates it inside a
     * temp directory that is ours, as it refuses a directory that holds other files.
     */
    private final Path dataDir;
    private final int port;
    private String token;

    private MusigdProcess(Process process, Path walletDir, boolean ownsWalletDir, Path logFile,
                          Path dataDir, int port) {
        this.process = process;
        this.walletDir = walletDir;
        this.ownsWalletDir = ownsWalletDir;
        this.logFile = logFile;
        this.dataDir = dataDir;
        this.port = port;
    }

    /**
     * Launches musigd on {@code port} with a fresh, throwaway wallet directory.
     *
     * @param p2pAddr bitcoind's P2P address for compact-block-filter syncing, or {@code null} to
     *                run without chain syncing
     * @param pollSeconds how often the wallet re-syncs; keep it short so tests don't crawl
     */
    public static MusigdProcess start(int port,
                                      String rpcUrl,
                                      String rpcUser,
                                      String rpcPass,
                                      String p2pAddr,
                                      int pollSeconds) throws IOException {
        return start(port, rpcUrl, rpcUser, rpcPass, p2pAddr, pollSeconds, null);
    }

    /**
     * As {@link #start(int, String, String, String, String, int)}, but on a caller-supplied
     * wallet directory, so a test can stop and restart musigd against the same wallet. The
     * caller keeps ownership of (and responsibility for deleting) that directory.
     *
     * @param walletDir the wallet directory to hand to musigd, or {@code null} for a fresh
     *                  throwaway one
     */
    public static MusigdProcess start(int port,
                                      String rpcUrl,
                                      String rpcUser,
                                      String rpcPass,
                                      String p2pAddr,
                                      int pollSeconds,
                                      Path walletDir) throws IOException {
        Path binary = locateBinary();
        boolean ownsWalletDir = walletDir == null;
        if (ownsWalletDir) {
            walletDir = Files.createTempDirectory("bmp-wallet-it-");
        }
        Path logFile = Files.createTempFile("musigd-it-", ".log");
        Path workDir = Files.createTempDirectory("musigd-it-");
        Path dataDir = workDir.resolve("data");
        // musigd takes the bitcoind credentials only from a file, never on its command line.
        Path credentials = workDir.resolve("bitcoind-rpc.credentials");
        Files.writeString(credentials, rpcUser + ":" + rpcPass + "\n", StandardCharsets.UTF_8);

        List<String> command = new ArrayList<>(List.of(
                binary.toString(),
                "--port", String.valueOf(port),
                "--data-dir", dataDir.toString(),
                "--wallet-dir", walletDir.toString(),
                "--wallet-network", "regtest",
                "--wallet-poll-secs", String.valueOf(pollSeconds),
                "--bitcoin-rpc-url", rpcUrl,
                "--bitcoin-rpc-credentials-file", credentials.toString()));
        if (p2pAddr != null && !p2pAddr.isBlank()) {
            command.add("--wallet-peer");
            command.add(p2pAddr);
        }

        System.out.println("Starting musigd: " + String.join(" ", command));
        ProcessBuilder builder = new ProcessBuilder(command)
                .redirectErrorStream(true)
                .redirectOutput(logFile.toFile());
        // A RUST_LOG exported by the developer (e.g. debug, to diagnose a sync failure) wins.
        builder.environment().putIfAbsent("RUST_LOG", "info");

        MusigdProcess musigd =
                new MusigdProcess(builder.start(), walletDir, ownsWalletDir, logFile, dataDir, port);
        try {
            musigd.awaitCookie();
        } catch (RuntimeException e) {
            musigd.close();
            throw e;
        }
        return musigd;
    }

    private static Path locateBinary() {
        return TestProcessSupport.locateBinary("musigd.bin", "musigd", "cargo build --bin musigd");
    }

    /**
     * Blocks until musigd has written its cookie, which it does only after binding its port, or
     * the process dies / we time out.
     */
    private void awaitCookie() {
        Path cookie = dataDir.resolve("musigd.cookie");
        long deadline = System.currentTimeMillis() + STARTUP_TIMEOUT_MS;
        while (System.currentTimeMillis() < deadline) {
            if (!process.isAlive()) {
                throw new IllegalStateException(
                        "musigd exited during startup (code " + process.exitValue() + "):\n" + tailLog());
            }
            if (Files.exists(cookie)) {
                try {
                    for (String line : Files.readAllLines(cookie, StandardCharsets.US_ASCII)) {
                        if (line.startsWith("token=")) {
                            token = line.substring("token=".length());
                        }
                    }
                } catch (IOException e) {
                    throw new IllegalStateException("cannot read the musigd cookie", e);
                }
                if (token == null) {
                    throw new IllegalStateException("the musigd cookie holds no token");
                }
                System.out.println("musigd is accepting connections on port " + port);
                return;
            }
            sleep(250);
        }
        throw new IllegalStateException(
                "musigd did not write its cookie within " + STARTUP_TIMEOUT_MS + "ms:\n" + tailLog());
    }

    /** Adds this launch's token to every call, as musigd requires. */
    public ClientInterceptor authInterceptor() {
        Metadata headers = new Metadata();
        headers.put(Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER),
                "Bearer " + token);
        return MetadataUtils.newAttachHeadersInterceptor(headers);
    }

    /** The last few log lines, for putting a real cause in an assertion failure. */
    public String tailLog() {
        return TestProcessSupport.tailLog(logFile);
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted while waiting for musigd", e);
        }
    }

    @Override
    public void close() {
        if (process.isAlive()) {
            process.destroy();
            try {
                if (!process.waitFor(10, TimeUnit.SECONDS)) {
                    process.destroyForcibly();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                process.destroyForcibly();
            }
        }
        if (ownsWalletDir) {
            deleteRecursively(walletDir);
        }
        deleteRecursively(dataDir.getParent());
        // The log's usefulness is in `tailLog()`, which failures already embed in their message,
        // so there's nothing left to keep the file around for.
        try {
            Files.deleteIfExists(logFile);
        } catch (IOException ignored) {
            // Best effort — it's a temp file.
        }
    }

    /** Best-effort recursive delete, shared with tests that own their wallet directory. */
    public static void deleteRecursively(Path path) {
        try (var paths = Files.walk(path)) {
            paths.sorted((a, b) -> b.getNameCount() - a.getNameCount()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // Best effort — it's a temp dir.
                }
            });
        } catch (IOException ignored) {
            // Best effort.
        }
    }
}
