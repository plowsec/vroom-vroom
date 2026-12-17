package vroom;

import java.net.URL;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Collections;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * TLS check through the Java/Conscrypt path apps use:
 *   app_process -cp /data/local/tmp/vroom-android.dex / vroom.TlsCheck https://host:port/
 * Two lines:
 *   default  HttpsURLConnection as is (system and user CAs)
 *   system   trust from AndroidCAStore's "system:" entries only: what an
 *            app with targetSdk >= 24 and the default network security
 *            config trusts
 * Each: OK <http code> <peer subject> issuer <its issuer>, or FAIL
 * <exception>. Exit 0 if
 * the system line is OK.
 */
public final class TlsCheck {
    public static void main(String[] args) throws Exception {
        URL url = new URL(args[0]);
        check("default", url, null);
        KeyStore all = KeyStore.getInstance("AndroidCAStore");
        all.load(null, null);
        KeyStore sys = KeyStore.getInstance(KeyStore.getDefaultType());
        sys.load(null, null);
        int n = 0;
        for (String a : Collections.list(all.aliases())) {
            if (a.startsWith("system:")) {
                sys.setCertificateEntry(a, all.getCertificate(a));
                n++;
            }
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(sys);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tmf.getTrustManagers(), null);
        System.out.println("system CAs: " + n);
        System.exit(check("system", url, ctx) ? 0 : 1);
    }

    static boolean check(String what, URL url, SSLContext ctx) {
        try {
            HttpsURLConnection c = (HttpsURLConnection) url.openConnection();
            if (ctx != null) {
                c.setSSLSocketFactory(ctx.getSocketFactory());
            }
            c.setConnectTimeout(5000);
            c.setReadTimeout(5000);
            int code = c.getResponseCode();
            Certificate[] chain = c.getServerCertificates();
            String peer = "?";
            String issuer = "?";
            if (chain.length > 0 && chain[0] instanceof X509Certificate) {
                X509Certificate x = (X509Certificate) chain[0];
                peer = x.getSubjectX500Principal().getName();
                issuer = x.getIssuerX500Principal().getName();
            }
            System.out.println(what + " OK " + code + " " + peer + " issuer " + issuer);
            c.disconnect();
            return true;
        } catch (Exception e) {
            Throwable t = e;
            while (t.getCause() != null) {
                t = t.getCause();
            }
            System.out.println(what + " FAIL " + t);
            return false;
        }
    }
}
