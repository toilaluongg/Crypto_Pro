import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Demo input with deliberate flaws. The key below is a placeholder, not a real secret. */
class PaymentCrypto {
    private static final String DEV_KEY = "demo-only-key-16";
    private final byte[] nonce = new byte[12];

    byte[] sealBad(byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(DEV_KEY.getBytes(), "AES"),
                new GCMParameterSpec(128, nonce));
        return cipher.doFinal(data);
    }

    byte[] legacy(byte[] data, byte[] key) throws Exception {
        Cipher cipher = Cipher.getInstance("DESede/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "DESede"));
        return cipher.doFinal(data);
    }

    byte[] sealGood(byte[] data, byte[] key) throws Exception {
        byte[] fresh = new byte[12];
        new SecureRandom().nextBytes(fresh);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(128, fresh));
        return cipher.doFinal(data);
    }
}
