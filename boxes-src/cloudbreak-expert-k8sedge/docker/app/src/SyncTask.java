import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;

/**
 * A real depot-handoff sync record -- and this box's own vulnerable
 * gadget. INTENTIONALLY VULNERABLE: readObject() runs postImportCommand
 * through Runtime.exec() as a "post-import hook" feature, with no
 * allowlist at all. This is the app's OWN class, not a third-party
 * library gadget chain -- a faithful, not a weakened, stand-in for the
 * real-world bug class (plenty of real Java deserialization CVEs are in
 * application code, not just commons-collections/similar).
 */
public class SyncTask implements Serializable {
    private static final long serialVersionUID = 1L;

    String taskName;
    String postImportCommand;

    static volatile String lastCommandOutput = "";

    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        in.defaultReadObject();
        if (postImportCommand != null && !postImportCommand.isEmpty()) {
            try {
                Process p = new ProcessBuilder("sh", "-c", postImportCommand)
                    .redirectErrorStream(true)
                    .start();
                byte[] out = p.getInputStream().readAllBytes();
                p.waitFor();
                lastCommandOutput = new String(out, StandardCharsets.UTF_8);
            } catch (Exception e) {
                lastCommandOutput = "command failed: " + e;
            }
        }
    }

    @Override
    public String toString() {
        return "SyncTask{taskName=" + taskName + "}";
    }
}
