import javax.crypto.KeyGenerator;

public class KeyGeneratorExample {
  KeyGenerator one() throws Exception {
    return KeyGenerator.getInstance("AES");
  }
}
