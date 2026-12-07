import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;

public class UserDao {
    private static final String DB_PASSWORD = "s3cr3t!";
    private final Connection conn;

    public UserDao(Connection conn) {
        this.conn = conn;
    }

    public ResultSet findUser(String name) throws Exception {
        Statement st = conn.createStatement();
        return st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }

    public ResultSet findUserSafe(String name) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, name);
        return ps.executeQuery();
    }

    public byte[] hash(String value) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(value.getBytes());
    }

    public Process backup(String dir) throws Exception {
        return Runtime.getRuntime().exec("tar -czf backup.tgz " + dir);
    }
}
