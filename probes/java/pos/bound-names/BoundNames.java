import java.security.MessageDigest;

class BoundNames {
  static final String t = "MD5";

  record Pair(String a, String b) {}

  void run(Object any, java.util.List<String> all) throws Exception {
    all.forEach(t -> get(MessageDigest.getInstance(t))); // bare lambda
    all.sort((t, u) -> get(MessageDigest.getInstance(t))); // two parameters
    all.sort((String t, String u) -> get(MessageDigest.getInstance(t))); // typed
    switch (any) {
      case String t -> MessageDigest.getInstance(t); // type pattern
      default -> MessageDigest.getInstance("SHA-1");
    }
    if (any instanceof Pair(String t, String u)) {
      MessageDigest.getInstance(t); // record pattern
    }
    for (String t : all) {
      MessageDigest.getInstance(t); // loop
    }
    try (Name t = open()) {
      MessageDigest.getInstance(t); // resource
    } catch (Exception t) {
      MessageDigest.getInstance(t); // catch
    }
    MessageDigest.getInstance(t); // after the pattern
  }

  void other() throws Exception {
    MessageDigest.getInstance(t); // the field
  }
}
