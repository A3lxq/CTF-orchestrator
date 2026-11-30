import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Nimbus Freight "fleet-sync" internal service -- no framework, just the
 * JDK's own built-in HttpServer, matching this project's own "hand-roll
 * a small, honest, just-enough service" philosophy rather than pulling
 * in a dependency.
 *
 * INTENTIONALLY VULNERABLE: /sync/import deserializes an untrusted,
 * attacker-supplied Java object with no filtering at all. The "gadget"
 * is this app's own SyncTask class (see SyncTask.java) -- a deliberately
 * vulnerable application-defined class, not a brittle third-party
 * gadget chain (commons-collections etc.) that would be version-
 * sensitive and liable to break. Real-world Java deserialization bugs
 * are just as often the application's own classes as a well-known
 * library's -- this is a faithful, not a weakened, stand-in.
 */
public class App {
    static String secret;

    static String flag(int n) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] digest = mac.doFinal(("cloudbreak-expert-k8sedge:" + n).getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (int i = 0; i < 5; i++) hex.append(String.format("%02x", digest[i]));
            return "HLC{" + hex + "}";
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    static boolean adminAuthOk(HttpExchange ex) throws IOException {
        String auth = ex.getRequestHeaders().getFirst("Authorization");
        String expected = "Basic " + Base64.getEncoder().encodeToString(
            ("admin:" + flag(6)).getBytes(StandardCharsets.UTF_8));
        if (auth != null && auth.equals(expected)) {
            return true;
        }
        ex.getResponseHeaders().set("WWW-Authenticate", "Basic realm=\"fleet-sync admin\"");
        send(ex, 401, "auth required\n");
        return false;
    }

    static void send(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    public static void main(String[] args) throws IOException {
        secret = System.getenv("CTF_SECRET");
        if (secret == null || secret.isEmpty()) {
            System.err.println("CTF_SECRET not set");
            System.exit(1);
        }

        HttpServer server = HttpServer.create(new InetSocketAddress(5000), 0);

        server.createContext("/", (HttpHandler) ex -> send(ex, 200,
            "Nimbus Freight -- fleet-sync internal service\n\n" +
            "See /docs for the API.\n\n" +
            "<!-- " + flag(1) + " -->\n"));

        server.createContext("/docs", (HttpHandler) ex -> send(ex, 200,
            "fleet-sync API (internal)\n" +
            "  POST /sync/import -- import a serialized SyncTask record from a depot handoff\n\n" +
            flag(2) + "\n"));

        server.createContext("/sync/import", (HttpHandler) ex -> {
            if (!"POST".equals(ex.getRequestMethod())) {
                send(ex, 405, "POST only\n");
                return;
            }
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            ex.getRequestBody().transferTo(buf);
            byte[] raw;
            try {
                raw = Base64.getDecoder().decode(buf.toByteArray());
            } catch (IllegalArgumentException e) {
                send(ex, 400, "bad base64\n");
                return;
            }
            try {
                ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(raw));
                Object obj = ois.readObject();
                send(ex, 200, "import accepted: " + obj + "\n" + SyncTask.lastCommandOutput + "\n");
            } catch (Exception e) {
                // INTENTIONALLY VULNERABLE verbose error handling (same
                // "debug mode left on" trope this project already uses
                // elsewhere, e.g. intermediate-portside's own
                // app.debug = True) -- the real class name on the
                // classpath shows up right here, which is exactly the
                // hint a real player needs to build the right gadget.
                send(ex, 500,
                    "import failed: " + e + "\n" +
                    "stack: " + java.util.Arrays.toString(e.getStackTrace()) + "\n\n" +
                    "DEBUG: SyncTask.postImportCommand runs via Runtime.exec() on deserialize -- " +
                    "whoever wrote this never scoped it down to a fixed allowlist.\n" +
                    flag(3) + "\n");
            }
        });

        // /admin and /admin/ops are gated on a Basic-Auth password that
        // is EXACTLY flag(6)'s own value -- the same value the stolen
        // ServiceAccount token unlocks by reading the real Kubernetes
        // Secret this box's spec declares (see k8s_secret_exposure in
        // the spec YAML: flag_number: 6). The orchestrator computes a
        // k8s_secret_exposure Secret's content with the exact same
        // HMAC formula this app's own flag() method uses, so comparing
        // against flag(6) directly here is correct -- no separate
        // "secret cache" file or k8s API call needed on the app's own
        // side, the two sides just happen to agree on the same value
        // by construction.
        server.createContext("/admin", (HttpHandler) ex -> {
            if (!adminAuthOk(ex)) return;
            send(ex, 200, "fleet-sync admin console\n\n" + flag(7) + "\n\nSee /admin/ops for cluster ops notes.\n");
        });

        server.createContext("/admin/ops", (HttpHandler) ex -> {
            if (!adminAuthOk(ex)) return;
            send(ex, 200, "cluster ops notes\n\n" + flag(8) + "\n");
        });

        server.setExecutor(null);
        server.start();
        System.out.println("[*] cloudbreak-expert-k8sedge fleet-sync listening on :5000");
    }
}
