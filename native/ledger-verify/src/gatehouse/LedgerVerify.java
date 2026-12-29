package gatehouse;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.List;

/**
 * Independent verifier for Gatehouse's tamper-evident audit log and evidence files.
 *
 * <p>The audit log is written by the Python hub. Each entry stores the hash of the entry
 * before it, so changing, removing or reordering any entry breaks every hash after it.
 * This tool re-checks the chain in a second language with its own code, so a bug or a
 * change in the Python writer cannot quietly hide tampering.
 *
 * <pre>
 *   java -jar ledger-verify.jar chain  audit_chain.tsv
 *   java -jar ledger-verify.jar files  SHA256SUMS
 * </pre>
 *
 * <p>Chain file: one entry per line, tab separated:
 * {@code seq  ts  event  prev_hash  hash  payload_base64}, where
 * {@code hash = sha256(prev_hash \n seq \n ts \n event \n payload)} and the first
 * {@code prev_hash} is 64 zeros.
 *
 * <p>Prints one line of JSON. Exit code 0 when everything checks out, 1 when it does not.
 */
public final class LedgerVerify {

    static final String GENESIS = "0".repeat(64);

    private LedgerVerify() {}

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && (args[0].equals("--version"))) {
            System.out.println("ledger-verify 1.0.0");
            return;
        }
        if (args.length != 2 || !(args[0].equals("chain") || args[0].equals("files"))) {
            System.err.println("usage: ledger-verify chain <audit_chain.tsv> | files <SHA256SUMS>");
            System.exit(2);
        }
        Result r = args[0].equals("chain") ? verifyChain(Paths.get(args[1])) : verifyFiles(Paths.get(args[1]));
        System.out.println(r.toJson());
        System.exit(r.ok ? 0 : 1);
    }

    /** Outcome of a check, printed as JSON. */
    static final class Result {
        final String mode;
        boolean ok = true;
        int checked;
        Integer firstBad;
        String problem = "";
        String lastHash = "";

        Result(String mode) {
            this.mode = mode;
        }

        void fail(int where, String why) {
            if (ok) {
                ok = false;
                firstBad = where;
                problem = why;
            }
        }

        String toJson() {
            return "{\"tool\":\"ledger-verify 1.0.0\",\"mode\":\"" + mode + "\",\"ok\":" + ok
                    + ",\"checked\":" + checked
                    + ",\"first_bad\":" + (firstBad == null ? "null" : firstBad)
                    + ",\"problem\":\"" + escape(problem) + "\""
                    + ",\"last_hash\":\"" + lastHash + "\"}";
        }
    }

    static Result verifyChain(Path file) throws IOException {
        Result r = new Result("chain");
        String prev = GENESIS;
        long expectedSeq = 1;
        try (BufferedReader in = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            String line;
            int lineNo = 0;
            while ((line = in.readLine()) != null) {
                lineNo++;
                if (line.isEmpty()) {
                    continue;
                }
                String[] f = line.split("\t", -1);
                if (f.length != 6) {
                    r.fail(lineNo, "line " + lineNo + " has " + f.length + " fields, expected 6");
                    break;
                }
                long seq;
                try {
                    seq = Long.parseLong(f[0]);
                } catch (NumberFormatException e) {
                    r.fail(lineNo, "line " + lineNo + " has a bad sequence number");
                    break;
                }
                if (seq != expectedSeq) {
                    r.fail((int) seq, "entry " + seq + " found where " + expectedSeq + " was expected (removed or reordered)");
                    break;
                }
                if (!f[3].equals(prev)) {
                    r.fail((int) seq, "entry " + seq + " does not point to the entry before it");
                    break;
                }
                String payload;
                try {
                    payload = new String(Base64.getDecoder().decode(f[5]), StandardCharsets.UTF_8);
                } catch (IllegalArgumentException e) {
                    r.fail((int) seq, "entry " + seq + " payload is not valid Base64");
                    break;
                }
                String expected = sha256Hex(prev + "\n" + f[0] + "\n" + f[1] + "\n" + f[2] + "\n" + payload);
                if (!expected.equals(f[4])) {
                    r.fail((int) seq, "entry " + seq + " was changed after it was written");
                    break;
                }
                prev = f[4];
                expectedSeq++;
                r.checked++;
            }
        }
        r.lastHash = prev;
        return r;
    }

    static Result verifyFiles(Path sums) throws IOException {
        Result r = new Result("files");
        Path base = sums.toAbsolutePath().getParent();
        List<String> lines = Files.readAllLines(sums, StandardCharsets.UTF_8);
        int lineNo = 0;
        for (String line : lines) {
            lineNo++;
            if (line.isBlank()) {
                continue;
            }
            int split = line.indexOf("  ");
            if (split != 64) {
                r.fail(lineNo, "line " + lineNo + " is not in sha256sum format");
                break;
            }
            String want = line.substring(0, 64).toLowerCase();
            Path target = base.resolve(line.substring(66)).normalize();
            if (!target.startsWith(base)) {
                r.fail(lineNo, "line " + lineNo + " points outside the evidence folder");
                break;
            }
            if (!Files.exists(target)) {
                r.fail(lineNo, "missing file: " + line.substring(66));
                break;
            }
            try (InputStream is = Files.newInputStream(target)) {
                String got = sha256Hex(is);
                if (!got.equals(want)) {
                    r.fail(lineNo, "changed file: " + line.substring(66));
                    break;
                }
            }
            r.checked++;
        }
        return r;
    }

    static String sha256Hex(String s) {
        return hex(digest().digest(s.getBytes(StandardCharsets.UTF_8)));
    }

    static String sha256Hex(InputStream in) throws IOException {
        MessageDigest md = digest();
        byte[] buf = new byte[1 << 16];
        int n;
        while ((n = in.read(buf)) > 0) {
            md.update(buf, 0, n);
        }
        return hex(md.digest());
    }

    private static MessageDigest digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is missing from this Java runtime", e);
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

}
