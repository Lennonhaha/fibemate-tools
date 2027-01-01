import javax.crypto.Cipher;
import java.security.MessageDigest;

public class JceCipher {
  Cipher cipher() throws Exception {
    return Cipher.getInstance("AES/GCM/NoPadding");
  }

  MessageDigest digest() throws Exception {
    return MessageDigest.getInstance("MD5");
  }
}
