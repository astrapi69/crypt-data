/**
 * The MIT License
 *
 * Copyright (C) 2015 Asterios Raptis
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
 * LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
 * OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package io.github.astrapi69.crypt.data.key;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

import javax.crypto.Cipher;
import javax.crypto.spec.PBEKeySpec;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PKCS8Generator;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder;
import org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder;
import org.bouncycastle.pkcs.PKCSException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.algorithm.compound.CompoundAlgorithm;
import io.github.astrapi69.crypt.api.algorithm.key.KeyPairGeneratorAlgorithm;
import io.github.astrapi69.crypt.api.type.KeystoreType;
import io.github.astrapi69.crypt.data.factory.CipherFactory;
import io.github.astrapi69.crypt.data.factory.KeyPairFactory;
import io.github.astrapi69.crypt.data.factory.KeySpecFactory;
import io.github.astrapi69.crypt.data.factory.KeyStoreFactory;
import io.github.astrapi69.crypt.data.key.reader.EncryptedPrivateKeyReader;
import io.github.astrapi69.crypt.data.key.reader.PemObjectReader;
import io.github.astrapi69.crypt.data.key.writer.EncryptedPrivateKeyWriter;

/**
 * Every method that takes a password takes it as characters too: a character array can be
 * overwritten by the caller once it is not needed any more, a {@link String} cannot. What such a
 * method does is what its sibling with the {@link String} does, the array is left as it was given,
 * and no password at all is refused rather than read as an empty one
 */
// the methods that take a password as text are tested for as long as they are there
@SuppressWarnings("deprecation")
class PasswordsAsCharactersTest
{

	private static KeyPair keyPair;

	private final char[] password = ("throwaway-" + UUID.randomUUID()).toCharArray();

	private final char[] passwordAsGiven = password.clone();

	private final char[] anotherPassword = ("throwaway-" + UUID.randomUUID()).toCharArray();

	@TempDir
	File temporaryDirectory;

	/** How a file protects the private key it holds with a password */
	enum ProtectedAs
	{
		/** the DER encoded PKCS#8 structure the writer of this library makes */
		DER,
		/** PEM with the header of OpenSSL's older format */
		TRADITIONAL_PEM,
		/** PEM with an encrypted PKCS#8 structure */
		PKCS_8_PEM
	}

	@BeforeAll
	static void registerBouncyCastleAndMakeAKey() throws Exception
	{
		Security.addProvider(new BouncyCastleProvider());
		keyPair = KeyPairFactory.newKeyPair(KeyPairGeneratorAlgorithm.RSA, 2048);
	}

	@AfterEach
	void thePasswordIsLeftAsItWasGiven()
	{
		assertArrayEquals(passwordAsGiven, password);
	}

	@ParameterizedTest
	@EnumSource(ProtectedAs.class)
	@DisplayName("a protected key opens with the characters, whatever way it is asked for")
	void theCharactersOpenAProtectedKey(final ProtectedAs protection) throws Exception
	{
		File keyFile = protectedKeyFile(protection);

		assertKey(EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(keyFile, password));
		assertKey(
			EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(keyFile, password, "RSA"));
		assertKey(EncryptedPrivateKeyReader.getPrivateKey(keyFile, password).orElseThrow());
	}

	@Test
	@DisplayName("a wrong password opens no key of the PKCS#8 formats")
	void anotherPasswordOpensNothing() throws Exception
	{
		File derFile = protectedKeyFile(ProtectedAs.DER);
		File pemFile = protectedKeyFile(ProtectedAs.PKCS_8_PEM);

		assertThrows(InvalidKeySpecException.class, () -> EncryptedPrivateKeyReader
			.readPasswordProtectedPrivateKey(derFile, anotherPassword));
		assertThrows(PKCSException.class, () -> EncryptedPrivateKeyReader
			.readPasswordProtectedPrivateKey(pemFile, anotherPassword));
		assertTrue(EncryptedPrivateKeyReader.getPrivateKey(derFile, anotherPassword).isEmpty());
	}

	@ParameterizedTest
	@EnumSource(value = ProtectedAs.class, names = { "TRADITIONAL_PEM", "PKCS_8_PEM" })
	@DisplayName("the characters open the key pair of a PEM file")
	void theCharactersOpenTheKeyPairOfAPemFile(final ProtectedAs protection) throws Exception
	{
		KeyPair opened = EncryptedPrivateKeyReader.getKeyPair(protectedKeyFile(protection),
			password);

		assertKey(opened.getPrivate());
	}

	@Test
	@DisplayName("the PEM reader opens a key of the older format with the characters")
	void thePemReaderOpensAKeyOfTheOlderFormat() throws Exception
	{
		assertKey(PemObjectReader
			.readPemPrivateKey(protectedKeyFile(ProtectedAs.TRADITIONAL_PEM), password)
			.orElseThrow());
		assertTrue(PemObjectReader
			.readPemPrivateKey(protectedKeyFile(ProtectedAs.PKCS_8_PEM), password).isEmpty());
	}

	@Test
	@DisplayName("a PEM file without a password opens with none, as characters and as a String")
	void aPemFileWithoutAPasswordOpensWithNone() throws Exception
	{
		File keyFile = pemFileOf(keyPair.getPrivate());

		assertKey(EncryptedPrivateKeyReader.getKeyPair(keyFile, (char[])null).getPrivate());
		assertKey(EncryptedPrivateKeyReader.getKeyPair(keyFile, (String)null).getPrivate());
		assertTrue(PemObjectReader.readPemPrivateKey(keyFile, (char[])null).isEmpty());
		assertTrue(PemObjectReader.readPemPrivateKey(keyFile, (String)null).isEmpty());
	}

	@Test
	@DisplayName("what the characters protect, the same password as a String opens, and the reverse")
	void charactersAndStringAreOnePassword() throws Exception
	{
		String sameAsString = new String(password);

		byte[] withCharacters = EncryptedPrivateKeyWriter
			.encryptPrivateKeyWithPassword(keyPair.getPrivate(), password);
		byte[] withString = EncryptedPrivateKeyWriter
			.encryptPrivateKeyWithPassword(keyPair.getPrivate(), sameAsString);

		assertKey(EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(withCharacters,
			sameAsString));
		assertKey(EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(withString, password));
		assertKey(
			EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(withString, password, "RSA"));
		assertKey(EncryptedPrivateKeyWriter.getPasswordProtectedPrivateKey(withString, password));
		assertKey(
			EncryptedPrivateKeyWriter.getPasswordProtectedPrivateKey(withCharacters, sameAsString));
	}

	@Test
	@DisplayName("the characters protect a key that is written to a stream, which is closed")
	void theCharactersProtectAKeyWrittenToAStream() throws Exception
	{
		ClosingStream stream = new ClosingStream();

		EncryptedPrivateKeyWriter.encryptPrivateKeyWithPassword(keyPair.getPrivate(), stream,
			password);

		assertTrue(stream.closed);
		assertKey(EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(stream.toByteArray(),
			password));
	}

	@Test
	@DisplayName("a stream is closed when no password is given, as characters and as a String")
	void aStreamIsClosedWithoutAPassword()
	{
		ClosingStream stream = new ClosingStream();
		ClosingStream anotherStream = new ClosingStream();

		assertThrows(NullPointerException.class, () -> EncryptedPrivateKeyWriter
			.encryptPrivateKeyWithPassword(keyPair.getPrivate(), stream, (char[])null));
		assertThrows(NullPointerException.class, () -> EncryptedPrivateKeyWriter
			.encryptPrivateKeyWithPassword(keyPair.getPrivate(), anotherStream, (String)null));

		assertTrue(stream.closed);
		assertTrue(anotherStream.closed);
		assertEquals(0, stream.size());
		assertEquals(0, anotherStream.size());
	}

	@Test
	@DisplayName("the PEM reader refuses no file, as with a String")
	void thePemReaderRefusesNoFile()
	{
		assertThrows(NullPointerException.class,
			() -> PemObjectReader.readPemPrivateKey((File)null, password));
	}

	@Test
	@DisplayName("a key store that was stored with a String opens with the characters")
	void aKeyStoreStoredWithAStringOpensWithTheCharacters() throws Exception
	{
		File keystoreFile = new File(temporaryDirectory, "keystore");
		KeyStore keyStore = KeyStoreFactory.newKeyStore(keystoreFile, KeystoreType.PKCS12.getType(),
			password);
		KeyStoreExtensions.addCertificate(keyStore, "first",
			TestObjectFactory.newCertificateForTests(keyPair.getPrivate()));

		KeyStoreExtensions.store(keyStore, keystoreFile, new String(password));

		assertEquals(List.of("first"), aliasesIn(keystoreFile));
	}

	@Test
	@DisplayName("a certificate is stored and an alias deleted with the characters")
	void aKeyStoreIsWrittenWithTheCharacters() throws Exception
	{
		File keystoreFile = new File(temporaryDirectory, "keystore");
		KeyStore keyStore = KeyStoreFactory.newKeyStore(keystoreFile, KeystoreType.PKCS12.getType(),
			password);
		Certificate certificate = TestObjectFactory.newCertificateForTests(keyPair.getPrivate());

		KeyStoreExtensions.addAndStoreCertificate(keyStore, keystoreFile, password, "first",
			certificate);
		KeyStoreExtensions.addAndStoreCertificate(keyStore, keystoreFile, password, "second",
			certificate);
		assertEquals(List.of("first", "second"), aliasesIn(keystoreFile));

		KeyStoreExtensions.deleteAlias(keystoreFile, "second", password);
		assertEquals(List.of("first"), aliasesIn(keystoreFile));
	}

	@Test
	@DisplayName("a cipher and its key specification are made from the characters")
	void aCipherIsMadeFromTheCharacters() throws Exception
	{
		byte[] salt = { 1, 2, 3, 4, 5, 6, 7, 8 };
		int iterationCount = 1000;
		String algorithm = CompoundAlgorithm.PBE_WITH_MD5_AND_DES.getAlgorithm();
		byte[] content = "a content".getBytes(StandardCharsets.UTF_8);

		byte[] encrypted = CipherFactory
			.newCipher(password, algorithm, salt, iterationCount, Cipher.ENCRYPT_MODE)
			.doFinal(content);
		assertFalse(Arrays.equals(content, encrypted));
		assertArrayEquals(content, CipherFactory
			.newCipher(new String(password), algorithm, salt, iterationCount, Cipher.DECRYPT_MODE)
			.doFinal(encrypted));

		PBEKeySpec keySpec = (PBEKeySpec)KeySpecFactory.newPBEKeySpec(password, salt,
			iterationCount);
		assertArrayEquals(password, keySpec.getPassword());
		assertArrayEquals(salt, keySpec.getSalt());
		assertEquals(iterationCount, keySpec.getIterationCount());
		assertArrayEquals(password,
			((PBEKeySpec)KeySpecFactory.newPBEKeySpec(password)).getPassword());
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("callsWithoutAPassword")
	@DisplayName("no password is refused and not read as an empty one, and no file changes")
	void noPasswordIsRefused(final CallWithoutAPassword callWithoutAPassword) throws Exception
	{
		File file = new File(temporaryDirectory, "file");
		callWithoutAPassword.preparation().prepare(file);
		byte[] before = Files.readAllBytes(file.toPath());

		NullPointerException refusal = assertThrows(NullPointerException.class,
			() -> callWithoutAPassword.call().prepare(file));

		assertEquals("a password is required", refusal.getMessage());
		assertArrayEquals(before, Files.readAllBytes(file.toPath()));
	}

	static Stream<CallWithoutAPassword> callsWithoutAPassword()
	{
		char[] none = null;
		char[] some = ("throwaway-" + UUID.randomUUID()).toCharArray();
		OnAFile aProtectedKey = file -> EncryptedPrivateKeyWriter
			.encryptPrivateKeyWithPassword(keyPair.getPrivate(), file, some);
		OnAFile aKeyStore = file -> KeyStoreFactory.newKeyStore(file, KeystoreType.PKCS12.getType(),
			some);
		return Stream.of(
			new CallWithoutAPassword("EncryptedPrivateKeyReader, DER file", aProtectedKey,
				file -> EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(file, none)),
			new CallWithoutAPassword("EncryptedPrivateKeyReader, DER file and algorithm",
				aProtectedKey,
				file -> EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(file, none,
					"RSA")),
			new CallWithoutAPassword("EncryptedPrivateKeyReader, PEM of the older format",
				file -> writeTraditionalPem(file, some),
				file -> EncryptedPrivateKeyReader.getKeyPair(file, none)),
			new CallWithoutAPassword("EncryptedPrivateKeyReader, PKCS#8 PEM",
				file -> writePkcs8Pem(file, some),
				file -> EncryptedPrivateKeyReader.getKeyPair(file, none)),
			new CallWithoutAPassword("PemObjectReader", file -> writeTraditionalPem(file, some),
				file -> PemObjectReader.readPemPrivateKey(file, none)),
			new CallWithoutAPassword("EncryptedPrivateKeyWriter, file", aProtectedKey,
				file -> EncryptedPrivateKeyWriter
					.encryptPrivateKeyWithPassword(keyPair.getPrivate(), file, none)),
			new CallWithoutAPassword("EncryptedPrivateKeyWriter, bytes", aProtectedKey,
				file -> EncryptedPrivateKeyWriter
					.encryptPrivateKeyWithPassword(keyPair.getPrivate(), none)),
			new CallWithoutAPassword("EncryptedPrivateKeyWriter, reading", aProtectedKey,
				file -> EncryptedPrivateKeyWriter
					.getPasswordProtectedPrivateKey(Files.readAllBytes(file.toPath()), none)),
			new CallWithoutAPassword("KeyStoreExtensions, certificate", aKeyStore,
				file -> KeyStoreExtensions.addAndStoreCertificate(
					KeyStoreFactory.loadKeyStore(file, KeystoreType.PKCS12.getType(), some), file,
					none, "alias", TestObjectFactory.newCertificateForTests(keyPair.getPrivate()))),
			new CallWithoutAPassword("KeyStoreExtensions, private key", aKeyStore,
				file -> KeyStoreExtensions.addAndStorePrivateKey(
					KeyStoreFactory.loadKeyStore(file, KeystoreType.PKCS12.getType(), some), file,
					"alias", keyPair.getPrivate(), none,
					new Certificate[] {
							TestObjectFactory.newCertificateForTests(keyPair.getPrivate()) })),
			new CallWithoutAPassword("KeyStoreExtensions, alias", aKeyStore,
				file -> KeyStoreExtensions.deleteAlias(file, "alias", none)),
			new CallWithoutAPassword("CipherFactory", aKeyStore,
				file -> CipherFactory.newCipher(none,
					CompoundAlgorithm.PBE_WITH_MD5_AND_DES.getAlgorithm(), new byte[8], 1000,
					Cipher.ENCRYPT_MODE)),
			new CallWithoutAPassword("KeySpecFactory", aKeyStore,
				file -> KeySpecFactory.newPBEKeySpec(none)));
	}

	/**
	 * A call that is given no password
	 *
	 * @param name
	 *            the name of the case
	 * @param preparation
	 *            what writes the file the call works on
	 * @param call
	 *            the call
	 */
	record CallWithoutAPassword(String name, OnAFile preparation, OnAFile call) {
		@Override
		public String toString()
		{
			return name;
		}
	}

	/** Something that is done with a file */
	@FunctionalInterface
	interface OnAFile
	{
		void prepare(File file) throws Exception;
	}

	/** A stream that remembers whether it was closed */
	private static final class ClosingStream extends ByteArrayOutputStream
	{
		private boolean closed;

		@Override
		public void close() throws IOException
		{
			closed = true;
			super.close();
		}
	}

	private List<String> aliasesIn(final File keystoreFile) throws Exception
	{
		return Collections
			.list(KeyStoreFactory
				.loadKeyStore(keystoreFile, KeystoreType.PKCS12.getType(), password).aliases())
			.stream().sorted().toList();
	}

	private File protectedKeyFile(final ProtectedAs protection) throws Exception
	{
		File keyFile = new File(temporaryDirectory, protection.name());
		switch (protection)
		{
			case DER -> EncryptedPrivateKeyWriter
				.encryptPrivateKeyWithPassword(keyPair.getPrivate(), keyFile, password);
			case TRADITIONAL_PEM -> writeTraditionalPem(keyFile, password);
			case PKCS_8_PEM -> writePkcs8Pem(keyFile, password);
		}
		return keyFile;
	}

	private File pemFileOf(final PrivateKey privateKey) throws Exception
	{
		File keyFile = new File(temporaryDirectory, "plain");
		try (JcaPEMWriter pemWriter = new JcaPEMWriter(new FileWriter(keyFile)))
		{
			pemWriter.writeObject(privateKey);
		}
		return keyFile;
	}

	private static void writeTraditionalPem(final File keyFile, final char[] protection)
		throws Exception
	{
		try (JcaPEMWriter pemWriter = new JcaPEMWriter(new FileWriter(keyFile)))
		{
			pemWriter.writeObject(keyPair.getPrivate(),
				new JcePEMEncryptorBuilder("AES-256-CBC").build(protection));
		}
	}

	private static void writePkcs8Pem(final File keyFile, final char[] protection) throws Exception
	{
		try (JcaPEMWriter pemWriter = new JcaPEMWriter(new FileWriter(keyFile)))
		{
			pemWriter.writeObject(new JcaPKCS8Generator(keyPair.getPrivate(),
				new JceOpenSSLPKCS8EncryptorBuilder(PKCS8Generator.AES_256_CBC)
					.setPassword(protection).build()));
		}
	}

	private static void assertKey(final PrivateKey opened)
	{
		assertArrayEquals(keyPair.getPrivate().getEncoded(), opened.getEncoded());
	}
}
