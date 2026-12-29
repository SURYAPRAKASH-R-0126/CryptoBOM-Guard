import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;

public class CryptoUtil {
    public void legacyEncrypt() throws Exception {
        // Matches the exact Infotact Project 2 example:
        Cipher cipher = Cipher.getInstance("DES");
        Cipher ecb = Cipher.getInstance("AES/ECB/PKCS5Padding");
        MessageDigest md = MessageDigest.getInstance("MD5");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
    }
}
