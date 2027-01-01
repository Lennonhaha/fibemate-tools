import java.security.MessageDigest;

public class MessageDigestExample {
  MessageDigest one() throws Exception {
    return MessageDigest.getInstance("MD5");
  }

  MessageDigest two() throws Exception {
    return MessageDigest.getInstance("SHA-256");
  }
}
