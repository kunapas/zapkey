// End-to-end check against the real Mac app over a real socket, using the same Java crypto
// calls the Android app uses (EC P-256, X.509 key encoding, "SHA256withECDSA" DER signatures).
//
//   java InteropTest.java seed <configDir> <port>   write a config.json containing a test phone
//   java InteropTest.java run  <configDir> <port>   talk to the app started with that config
//
// It never sends "lock" and only sends "unlock" while the Mac is already unlocked, so it has no
// effect on the screen.

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;

public class InteropTest {
    static int failures = 0, checks = 0;

    static void expect(boolean ok, String what) {
        checks++;
        if (!ok) { failures++; System.out.println("FAIL: " + what); }
    }

    static String b64(byte[] b) { return Base64.getEncoder().encodeToString(b); }

    static String keyId(byte[] auth, byte[] device) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(auth); md.update(device);
        byte[] h = md.digest();
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) sb.append(String.format("%02X", h[i]));
        return sb.toString();
    }

    static String send(int port, String line) throws IOException {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", port), 3000);
            s.setSoTimeout(8000);
            s.getOutputStream().write((line + "\n").getBytes(StandardCharsets.UTF_8));
            s.getOutputStream().flush();
            String reply = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8)).readLine();
            return reply == null ? "" : reply;
        }
    }

    static String field(String json, String key) {
        int i = json.indexOf("\"" + key + "\":");
        if (i < 0) return null;
        int start = i + key.length() + 3;
        if (json.charAt(start) == '"') {
            int end = json.indexOf('"', start + 1);
            return json.substring(start + 1, end).replace("\\/", "/");
        }
        int end = start;
        while (end < json.length() && ",}".indexOf(json.charAt(end)) < 0) end++;
        return json.substring(start, end);
    }

    static String sign(PrivateKey key, String action, String macId, String nonce) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(key);
        s.update(("zapkey-v1|" + action + "|" + macId + "|" + nonce).getBytes(StandardCharsets.UTF_8));
        return b64(s.sign());
    }

    static KeyPair newKey() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        return g.generateKeyPair();
    }

    public static void main(String[] args) throws Exception {
        Path dir = Paths.get(args[1]);
        int port = Integer.parseInt(args[2]);
        String macId = "TEST-MAC-ID";

        if (args[0].equals("seed")) {
            KeyPair auth = newKey(), device = newKey();
            Files.createDirectories(dir);
            Files.write(dir.resolve("auth.pk8"), auth.getPrivate().getEncoded());
            Files.write(dir.resolve("device.pk8"), device.getPrivate().getEncoded());
            String id = keyId(auth.getPublic().getEncoded(), device.getPublic().getEncoded());
            Files.writeString(dir.resolve("id.txt"), id);
            Files.writeString(dir.resolve("config.json"),
                "{\"macId\":\"" + macId + "\",\"port\":" + port + ",\"devices\":[{\"id\":\"" + id
                + "\",\"name\":\"Interop Phone\",\"authKey\":\"" + b64(auth.getPublic().getEncoded())
                + "\",\"deviceKey\":\"" + b64(device.getPublic().getEncoded())
                + "\",\"addedAt\":\"2026-12-03T00:00:00Z\"}]}");
            System.out.println("Seeded " + dir);
            return;
        }

        KeyFactory kf = KeyFactory.getInstance("EC");
        PrivateKey auth = kf.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(dir.resolve("auth.pk8"))));
        PrivateKey device = kf.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(dir.resolve("device.pk8"))));
        String id = Files.readString(dir.resolve("id.txt")).trim();
        String helloReq = "{\"op\":\"hello\",\"keyId\":\"" + id + "\"}";

        String hello = send(port, helloReq);
        System.out.println("hello -> " + hello);
        expect("true".equals(field(hello, "ok")), "hello accepted for the seeded phone");
        expect(macId.equals(field(hello, "macId")), "macId round-trips");
        boolean locked = "true".equals(field(hello, "locked"));
        expect(!locked, "Mac reports unlocked (it is in use right now)");
        if (locked) { System.out.println("Mac is locked; stopping before sending any action."); System.exit(1); }

        String nonce = field(hello, "nonce");
        String act = send(port, "{\"op\":\"act\",\"keyId\":\"" + id + "\",\"action\":\"unlock\",\"nonce\":\"" + nonce
            + "\",\"sig\":\"" + sign(auth, "unlock", macId, nonce) + "\"}");
        System.out.println("act (valid signature) -> " + act);
        expect("already_unlocked".equals(field(act, "result")), "Java-made signature verifies on the Mac");

        String replay = send(port, "{\"op\":\"act\",\"keyId\":\"" + id + "\",\"action\":\"unlock\",\"nonce\":\"" + nonce
            + "\",\"sig\":\"" + sign(auth, "unlock", macId, nonce) + "\"}");
        expect("expired".equals(field(replay, "error")), "replay refused");

        nonce = field(send(port, helloReq), "nonce");
        String wrongKey = send(port, "{\"op\":\"act\",\"keyId\":\"" + id + "\",\"action\":\"unlock\",\"nonce\":\"" + nonce
            + "\",\"sig\":\"" + sign(device, "unlock", macId, nonce) + "\"}");
        System.out.println("act (wrong key) -> " + wrongKey);
        expect("bad_signature".equals(field(wrongKey, "error")), "non-fingerprint key cannot unlock");

        // Live status, then the encrypted profile (wallpaper + account picture), decrypted the way Android does it.
        String status = send(port, "{\"op\":\"status\",\"keyId\":\"" + id + "\"}");
        System.out.println("status -> " + status);
        String hash = field(status, "profile");
        expect("true".equals(field(status, "ok")) && hash != null && hash.length() == 16, "status carries a profile hash");

        nonce = field(send(port, helloReq), "nonce");
        KeyPair eph = newKey();
        String ephB64 = b64(eph.getPublic().getEncoded());
        Signature ps = Signature.getInstance("SHA256withECDSA");
        ps.initSign(device);
        ps.update(("zapkey-v1|profile|" + macId + "|" + nonce + "|" + ephB64).getBytes(StandardCharsets.UTF_8));
        String reply = send(port, "{\"op\":\"profile\",\"keyId\":\"" + id + "\",\"nonce\":\"" + nonce
            + "\",\"ephKey\":\"" + ephB64 + "\",\"sig\":\"" + b64(ps.sign()) + "\"}");
        expect("true".equals(field(reply, "ok")) && hash.equals(field(reply, "hash")), "profile served");
        System.out.println("profile reply: " + reply.length() / 1024 + " KB on the wire");

        PublicKey macKey = kf.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(field(reply, "macKey"))));
        javax.crypto.KeyAgreement ka = javax.crypto.KeyAgreement.getInstance("ECDH");
        ka.init(eph.getPrivate());
        ka.doPhase(macKey, true);
        javax.crypto.Mac hm = javax.crypto.Mac.getInstance("HmacSHA256");
        hm.init(new javax.crypto.spec.SecretKeySpec(nonce.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] prk = hm.doFinal(ka.generateSecret());
        hm.init(new javax.crypto.spec.SecretKeySpec(prk, "HmacSHA256"));
        hm.update("zapkey-profile-v1".getBytes(StandardCharsets.UTF_8));
        byte[] key = hm.doFinal(new byte[]{1});
        byte[] sealed = Base64.getDecoder().decode(field(reply, "data"));
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        c.init(javax.crypto.Cipher.DECRYPT_MODE, new javax.crypto.spec.SecretKeySpec(key, "AES"),
            new javax.crypto.spec.GCMParameterSpec(128, sealed, 0, 12));
        String profile = new String(c.doFinal(sealed, 12, sealed.length - 12), StandardCharsets.UTF_8);
        expect(profile.contains("\"userName\"") && profile.contains("\"macName\""), "profile decrypts with Java ECDH + HKDF + AES-GCM");
        String serial = field(profile, "serial");
        System.out.println("specs: " + field(profile, "chip") + " | " + field(profile, "memory") + " | serial "
            + (serial == null ? "missing" : serial.replaceAll("[^\u2022]", "x")));
        expect(serial != null && serial.contains("\u2022") && serial.replace("\u2022", "").length() == 6,
            "serial arrives masked, last 6 characters only");
        expect(field(profile, "chip") != null && field(profile, "memory") != null, "chip and memory present");
        for (String part : new String[]{"wallpaper", "avatar"}) {
            String img = field(profile, part);
            expect(img != null, part + " present");
            if (img != null) {
                byte[] jpg = Base64.getDecoder().decode(img);
                Files.write(dir.resolve(part + ".jpg"), jpg);
                System.out.println(part + ": " + jpg.length / 1024 + " KB JPEG");
                expect(jpg.length > 1000 && (jpg[0] & 0xFF) == 0xFF && (jpg[1] & 0xFF) == 0xD8, part + " is a JPEG");
            }
        }

        // Waking: the profile carries the Mac's hardware address for the wake signal, and the
        // "come fully awake" request is accepted with the no-prompt key (harmless on an awake Mac).
        expect(profile.matches("(?s).*\"wake\":\\[\"[0-9a-f]{2}(:[0-9a-f]{2}){5}\".*"), "profile carries a wake address");
        nonce = field(send(port, helloReq), "nonce");
        String wake = send(port, "{\"op\":\"act\",\"keyId\":\"" + id + "\",\"action\":\"wake\",\"nonce\":\"" + nonce
            + "\",\"sig\":\"" + sign(device, "wake", macId, nonce) + "\"}");
        System.out.println("act (wake) -> " + wake);
        expect("awake".equals(field(wake, "result")), "wake request accepted");

        expect("not_paired".equals(field(send(port, "{\"op\":\"hello\",\"keyId\":\"FFFFFFFFFFFFFFFF\"}"), "error")), "stranger refused");
        expect("bad_request".equals(field(send(port, "this is not json"), "error")), "garbage refused");
        expect("not_pairing".equals(field(send(port, "{\"op\":\"pair\",\"name\":\"x\",\"authKey\":\"a\",\"deviceKey\":\"b\",\"proof\":\"c\"}"), "error")),
            "pairing refused when the Mac isn't in pairing mode");

        System.out.println(failures == 0 ? "All " + checks + " interop checks passed" : failures + " of " + checks + " FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }
}
