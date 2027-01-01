import java.security.KeyPairGenerator;

public class KeyPairGeneratorExample {
  KeyPairGenerator one() throws Exception {
    return KeyPairGenerator.getInstance("RSA");
  }
}
