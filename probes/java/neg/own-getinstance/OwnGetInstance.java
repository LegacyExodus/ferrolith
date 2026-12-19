import static java.security.MessageDigest.getInstance;

class OwnGetInstance {
  static Object getInstance(String name) {
    return name;
  }

  Object x = getInstance("MD5");
}
