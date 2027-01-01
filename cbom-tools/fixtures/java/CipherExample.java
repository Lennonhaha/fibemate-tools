import javax.crypto.Cipher;

public class CipherExample {
  Cipher modern() throws Exception {
    return Cipher.getInstance("AES/GCM/NoPadding");
  }

  Cipher legacy() throws Exception {
    return Cipher.getInstance("DES/ECB/PKCS5Padding");
  }
}
