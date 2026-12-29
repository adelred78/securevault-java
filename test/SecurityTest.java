import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;

/**
 * Vérifie les garanties de sécurité du coffre.
 *
 * Lancer depuis la racine du projet :
 *   javac -encoding UTF-8 -d out src/*.java test/*.java
 *   java -cp out SecurityTest
 */
public class SecurityTest {

    private static final String PASSWORD = "Mot-de-passe-de-test";

    private static int passed = 0;

    public static void main(String[] args) throws IOException {

        Path folder = Files.createTempDirectory("secure-vault-test");
        CryptoService crypto = new CryptoService();
        FileManager files = new FileManager();

        CryptoService.PasswordData account = crypto.hashPassword(PASSWORD);
        SecretKeySpec key = crypto.deriveEncryptionKey(PASSWORD, account.getSalt());

        check("Le bon mot de passe est accepté",
                crypto.verifyPassword(PASSWORD, account.getSalt(), account.getHash()));

        check("Un mauvais mot de passe est refusé",
                !crypto.verifyPassword("autre", account.getSalt(), account.getHash()));

        check("L'empreinte enregistrée n'est pas la clé de chiffrement",
                !Arrays.equals(Base64.getDecoder().decode(account.getHash()), key.getEncoded()));

        check("Deux comptes avec le même mot de passe ont des empreintes différentes",
                !account.getHash().equals(crypto.hashPassword(PASSWORD).getHash()));

        Path vault = Files.createDirectories(folder.resolve("vault"));
        Path recovered = Files.createDirectories(folder.resolve("recovered"));
        Path secret = folder.resolve("secret.txt");
        Files.writeString(secret, "Contenu confidentiel");

        files.addEncryptedFile(secret, vault, key);
        Path encrypted = vault.resolve("secret.txt.enc");

        check("Le fichier du coffre ne contient pas le texte en clair",
                !new String(Files.readAllBytes(encrypted), "ISO-8859-1").contains("confidentiel"));

        files.decryptEncryptedFile("secret.txt.enc", vault, recovered, key);

        check("Le fichier récupéré est identique à l'original",
                Files.readString(recovered.resolve("secret.txt")).equals("Contenu confidentiel"));

        byte[] altered = Files.readAllBytes(encrypted);
        altered[altered.length - 1] ^= 1;
        Files.write(vault.resolve("altered.txt.enc"), altered);

        check("Un fichier modifié est refusé",
                !files.decryptEncryptedFile("altered.txt.enc", vault, recovered, key));

        check("Un chemin hors du coffre est refusé",
                !files.deleteFile("../secret.txt", vault) && Files.exists(secret));

        // Compte jetable : le fichier des utilisateurs est remis en état ensuite
        Path usersFile = Path.of("data", "users.txt");
        byte[] usersBefore = Files.readAllBytes(usersFile);

        AuthService auth = new AuthService();
        String user = "test-" + System.nanoTime();
        auth.createUser(user, PASSWORD);
        auth.login(user, "faux1");
        auth.login(user, "faux2");
        auth.login(user, "faux3");

        Files.write(usersFile, usersBefore);

        check("Après 3 échecs, même le bon mot de passe est bloqué",
                auth.login(user, PASSWORD) == AuthService.LoginResult.LOCKED);

        System.out.println();
        System.out.println(passed + " tests réussis.");
    }

    private static void check(String name, boolean condition) {

        if (!condition) {
            throw new AssertionError("ÉCHEC : " + name);
        }

        passed++;
        System.out.println("OK  " + name);
    }
}
