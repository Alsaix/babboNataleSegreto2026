import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Generatore del Babbo Natale segreto 2026.
 *
 * Per ogni persona cifra il nome del destinatario con AES-256-GCM (chiave e nonce casuali)
 * e produce:
 *   - blobs.js   (pubblico): contiene SOLO i blob cifrati
 *   - links.txt  (privato):  un link personale per persona, con la chiave nel fragment (#)
 *
 * Formato del blob (base64url senza padding):  nonce(12) || ciphertext(32) || tag(16) = 60 byte
 * Dati associati (AAD): l'id della persona, in UTF-8.
 *
 * Uso:
 *   java BabboNataleSegreto2026.java test
 *   java BabboNataleSegreto2026.java pairs.csv ../site/blobs.js ../../private/links.txt https://UTENTE.github.io/REPO/
 */
public class BabboNataleSegreto2026 {

	private static final String ALGORITHM = "AES/GCM/NoPadding";
	private static final int KEY_LENGTH = 32;          // AES-256
	private static final int NONCE_LENGTH = 12;
	private static final int TAG_LENGTH = 16;
	private static final int PLAINTEXT_LENGTH = 32;    // nome UTF-8 + zeri di riempimento
	private static final int MAX_NAME_BYTES = PLAINTEXT_LENGTH - 1;

	private static final SecureRandom RANDOM = new SecureRandom();
	private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

	private static final class Pair {
		final String giver;
		final String receiver;

		Pair(String giver, String receiver) {
			this.giver = giver;
			this.receiver = receiver;
		}
	}

	public static void main(String[] args) throws Exception {
		if (args.length == 1 && args[0].equals("test")) {
			runTests();
		} else if (args.length == 4) {
			generate(Path.of(args[0]), Path.of(args[1]), Path.of(args[2]), args[3]);
		} else {
			System.out.println("Uso:");
			System.out.println("  java BabboNataleSegreto2026.java test");
			System.out.println("  java BabboNataleSegreto2026.java <pairs.csv> <blobs.js> <links.txt> <urlBase>");
		}
	}

	// ------------------------------------------------------------------ generazione

	private static void generate(Path pairsFile, Path blobsFile, Path linksFile, String baseUrl)
			throws Exception {
		List<Pair> pairs = readPairs(pairsFile);
		validate(pairs);

		// Ordine casuale: l'id di ciascuno non deve rivelare l'ordine del tuo sorteggio.
		Collections.shuffle(pairs, RANDOM);

		StringBuilder blobs = new StringBuilder("const BLOBS = {\n");
		StringBuilder links = new StringBuilder();

		for (int i = 0; i < pairs.size(); i++) {
			Pair pair = pairs.get(i);
			String id = String.valueOf(i);

			byte[] key = randomKey();
			byte[] blob = encrypt(pad(pair.receiver), key, id);

			// Autotest: rileggo il blob con la sua chiave e controllo che il nome torni uguale.
			String check = unpad(decrypt(blob, key, id));
			if (!check.equals(pair.receiver)) {
				throw new IllegalStateException("Autotest fallito per l'id " + id);
			}

			blobs.append("  \"").append(id).append("\": \"").append(B64.encodeToString(blob)).append("\"");
			blobs.append(i < pairs.size() - 1 ? ",\n" : "\n");

			links.append(pair.giver).append(": ")
					.append(baseUrl).append('#').append(id).append('.').append(B64.encodeToString(key))
					.append('\n');
		}
		blobs.append("};\n");

		write(blobsFile, blobs.toString());
		write(linksFile, links.toString());

		System.out.println("Fatto: " + pairs.size() + " blob in " + blobsFile);
		System.out.println("Link privati in " + linksFile + "  (NON pubblicarlo, NON metterlo nel repository)");
	}

	private static List<Pair> readPairs(Path file) throws IOException {
		List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8); // il CSV deve essere UTF-8
		List<Pair> pairs = new ArrayList<>();
		for (int n = 0; n < lines.size(); n++) {
			String line = lines.get(n);
			if (n == 0) {
				line = line.replace("\uFEFF", ""); // BOM aggiunto da alcuni editor Windows
			}
			line = line.trim();
			if (line.isEmpty()) {
				continue;
			}
			String[] parts = line.split(",", 2);
			if (parts.length != 2 || parts[0].isBlank() || parts[1].isBlank()) {
				throw new IllegalArgumentException("Riga " + (n + 1) + " non valida: " + line);
			}
			pairs.add(new Pair(parts[0].trim(), parts[1].trim()));
		}
		return pairs;
	}

	/** Controlli di coerenza: ognuno regala una volta, riceve una volta, mai a se stesso. */
	private static void validate(List<Pair> pairs) {
		if (pairs.size() < 2) {
			throw new IllegalArgumentException("Servono almeno 2 coppie.");
		}
		Set<String> givers = new HashSet<>();
		Set<String> receivers = new HashSet<>();
		for (Pair p : pairs) {
			if (p.giver.equals(p.receiver)) {
				throw new IllegalArgumentException(p.giver + " fa il regalo a se stesso.");
			}
			if (!givers.add(p.giver)) {
				throw new IllegalArgumentException(p.giver + " compare due volte come chi regala.");
			}
			if (!receivers.add(p.receiver)) {
				throw new IllegalArgumentException(p.receiver + " riceve due regali.");
			}
		}
		if (!givers.equals(receivers)) {
			throw new IllegalArgumentException("Chi regala e chi riceve non sono lo stesso gruppo di persone.");
		}
	}

	private static void write(Path file, String content) throws IOException {
		Path parent = file.toAbsolutePath().getParent();
		if (parent != null) {
			Files.createDirectories(parent);
		}
		Files.writeString(file, content, StandardCharsets.UTF_8);
	}

	// ------------------------------------------------------------------ padding

	/** Nome in UTF-8 dentro un buffer fisso da 32 byte, riempito di zeri. */
	static byte[] pad(String name) {
		byte[] raw = name.getBytes(StandardCharsets.UTF_8);
		if (raw.length == 0 || raw.length > MAX_NAME_BYTES) {
			throw new IllegalArgumentException(
					"Nome non valido (" + raw.length + " byte, massimo " + MAX_NAME_BYTES + "): " + name);
		}
		byte[] padded = new byte[PLAINTEXT_LENGTH];
		System.arraycopy(raw, 0, padded, 0, raw.length);
		return padded;
	}

	static String unpad(byte[] padded) {
		int end = padded.length;
		while (end > 0 && padded[end - 1] == 0) {
			end--;
		}
		return new String(padded, 0, end, StandardCharsets.UTF_8);
	}

	// ------------------------------------------------------------------ crittografia

	static byte[] randomKey() {
		byte[] key = new byte[KEY_LENGTH];
		RANDOM.nextBytes(key);
		return key;
	}

	/** Restituisce nonce || ciphertext || tag. Il nonce e' sempre nuovo, generato qui dentro. */
	static byte[] encrypt(byte[] plaintext, byte[] key, String id) throws GeneralSecurityException {
		byte[] nonce = new byte[NONCE_LENGTH];
		RANDOM.nextBytes(nonce);

		Cipher cipher = Cipher.getInstance(ALGORITHM);
		cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
				new GCMParameterSpec(TAG_LENGTH * 8, nonce));
		cipher.updateAAD(id.getBytes(StandardCharsets.UTF_8));
		byte[] ciphertextAndTag = cipher.doFinal(plaintext);

		byte[] blob = new byte[NONCE_LENGTH + ciphertextAndTag.length];
		System.arraycopy(nonce, 0, blob, 0, NONCE_LENGTH);
		System.arraycopy(ciphertextAndTag, 0, blob, NONCE_LENGTH, ciphertextAndTag.length);
		return blob;
	}

	static byte[] decrypt(byte[] blob, byte[] key, String id) throws GeneralSecurityException {
		if (blob.length < NONCE_LENGTH + TAG_LENGTH) {
			throw new IllegalArgumentException("Blob troppo corto");
		}
		Cipher cipher = Cipher.getInstance(ALGORITHM);
		cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
				new GCMParameterSpec(TAG_LENGTH * 8, blob, 0, NONCE_LENGTH));
		cipher.updateAAD(id.getBytes(StandardCharsets.UTF_8));
		return cipher.doFinal(blob, NONCE_LENGTH, blob.length - NONCE_LENGTH);
	}

	// ------------------------------------------------------------------ test

	private interface Action {
		void run() throws Exception;
	}

	private static void check(boolean condition, String message) {
		if (!condition) {
			throw new AssertionError(message);
		}
	}

	private static void expectFailure(String what, Class<? extends Exception> type, Action action) {
		try {
			action.run();
		} catch (Exception e) {
			if (type.isInstance(e)) {
				return;
			}
			throw new AssertionError("Eccezione sbagliata per '" + what + "': " + e);
		}
		throw new AssertionError("Doveva fallire: " + what);
	}

	private static void runTests() throws Exception {
		// Escape unicode: cosi' il file funziona anche se il compilatore legge male gli accenti.
		final String niccolo = "Niccol\u00f2";   // 8 byte in UTF-8
		final String e15 = "\u00e8".repeat(15);   // 30 byte
		final String e16 = "\u00e8".repeat(16);   // 32 byte -> troppo lungo

		byte[] key = randomKey();
		byte[] plaintext = pad(niccolo);
		byte[] blob = encrypt(plaintext, key, "7");

		// Round trip e dimensioni
		check(key.length == 32, "La chiave deve essere da 32 byte");
		check(blob.length == NONCE_LENGTH + PLAINTEXT_LENGTH + TAG_LENGTH,
				"Il blob deve essere di 60 byte, invece e' " + blob.length);
		check(Arrays.equals(plaintext, decrypt(blob, key, "7")), "Round trip fallito");
		check(unpad(decrypt(blob, key, "7")).equals(niccolo), "Il nome con accento non torna uguale");
		check(!Arrays.equals(blob, encrypt(plaintext, key, "7")), "Due cifrature identiche: nonce riusato?");

		// Manomissioni: nonce, ciphertext, tag
		for (int pos : new int[] { 0, NONCE_LENGTH, blob.length - 1 }) {
			byte[] tampered = blob.clone();
			tampered[pos] ^= 1;
			expectFailure("byte " + pos + " alterato", AEADBadTagException.class,
					() -> decrypt(tampered, key, "7"));
		}

		// AAD, chiave, lunghezza
		expectFailure("AAD diverso", AEADBadTagException.class, () -> decrypt(blob, key, "8"));
		expectFailure("chiave diversa", AEADBadTagException.class, () -> decrypt(blob, randomKey(), "7"));
		expectFailure("blob troppo corto", IllegalArgumentException.class, () -> decrypt(new byte[10], key, "7"));

		// Padding
		check(pad("a").length == PLAINTEXT_LENGTH, "Padding nome corto");
		check(pad("a".repeat(31)).length == PLAINTEXT_LENGTH, "Nome da 31 byte deve passare");
		expectFailure("nome da 32 byte", IllegalArgumentException.class, () -> pad("a".repeat(32)));
		check(unpad(pad(e15)).equals(e15), "Nome con 30 byte multibyte");
		expectFailure("16 caratteri da 2 byte = 32 byte", IllegalArgumentException.class, () -> pad(e16));
		expectFailure("nome vuoto", IllegalArgumentException.class, () -> pad(""));

		// Validazione coppie
		expectFailure("regalo a se stessi", IllegalArgumentException.class, () -> validate(List.of(
				new Pair("A", "A"), new Pair("B", "C"), new Pair("C", "B"))));
		expectFailure("gruppi diversi", IllegalArgumentException.class, () -> validate(List.of(
				new Pair("A", "B"), new Pair("B", "X"))));
		validate(List.of(new Pair("A", "B"), new Pair("B", "C"), new Pair("C", "A")));

		System.out.println("Tutti i test superati.");
	}
}
