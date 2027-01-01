import javax.crypto.Mac;

public class MacExample {
  Mac one() throws Exception {
    return Mac.getInstance("HmacSHA256");
  }
}
