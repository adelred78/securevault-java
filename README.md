# Secure Vault

**A command-line vault that encrypts your files.** Each user signs in, gets a private vault, and every file in it is encrypted with a key that only their password can produce. Written in plain Java, with no external library.

![Creating an account, encrypting a file, then being locked out after three wrong passwords](docs/demo.gif)

*A real session. The interface is in French, and passwords are never shown on screen.*

## What it protects against

| Threat | Protection |
|---|---|
| Someone reads the files in the vault | AES-256-GCM, with a new random IV for every file |
| Someone alters an encrypted file | GCM detects the change and refuses to decrypt |
| Someone steals the user list | Passwords are never stored, only a salted value derived with PBKDF2 (600,000 rounds) |
| Someone uses that list to open the vault | The stored value and the encryption key are independent |
| Someone guesses passwords | The account is locked for 30 seconds after 3 failures |
| Someone types `../` to leave their vault | Every path is normalized and checked |

Every important event is written to an audit log, without any password.

## One password, two keys

The same password is used to sign in and to encrypt, so the two must never be mixed up:

```mermaid
flowchart LR
  P[Password + salt] -->|PBKDF2, 600,000 rounds| M[Master key<br/>never stored]
  M -->|HMAC 'authentication'| H[Sign-in value<br/>saved in users.txt]
  M -->|HMAC 'encryption'| K[AES-256 key<br/>in memory only]
```

Knowing the saved value does not give you the encryption key.

> The first version saved the encryption key itself as the password hash: reading `users.txt` was enough to decrypt every file. This was fixed in December 2026, and a test now checks it. Accounts created before that no longer work.

## Run it

You need JDK 17 or later.

```bash
git clone https://github.com/adelred78/securevault-java.git
cd securevault-java
javac -encoding UTF-8 -d out src/*.java
java -cp out Main
```

## Tests

Nine checks cover the promises above, including a tampered file, a path outside the vault and the lockout.

```bash
javac -encoding UTF-8 -d out src/*.java test/*.java
java -cp out SecurityTest
```

## Code

| File | Role |
|---|---|
| `Main` | Menus |
| `AuthService` | Accounts, sign-in, lockout |
| `CryptoService` | Key derivation, encryption, decryption |
| `FileManager` | Files, users, path checks |
| `Vault` | Private folder of each user |
| `AuditLogger` | Audit log |

## Known limits

- The lockout is kept in memory, so restarting the program resets it.
- Recovered files are written in clear in `recovered/`.
- The names of the files in the vault are visible, only their content is encrypted.
- This is a learning project. For your real secrets, use an audited password manager.

---

Personal project by [Adel Redjemi](https://github.com/adelred78), started in September 2026 after the EPITECH Java bootcamp.
