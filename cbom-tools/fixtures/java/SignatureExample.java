import java.security.Signature;

public class SignatureExample {
  Signature one() throws Exception {
    return Signature.getInstance("SHA256withRSA");
  }

  Signature two() throws Exception {
    return Signature.getInstance("SHA256withECDSA");
  }
}
