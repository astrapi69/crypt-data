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
package io.github.astrapi69.crypt.data.key.reader;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.Security;
import java.security.spec.InvalidKeySpecException;
import java.util.Optional;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.meanbean.test.BeanTester;

import io.github.astrapi69.crypt.api.algorithm.key.KeyPairGeneratorAlgorithm;
import io.github.astrapi69.crypt.api.key.KeyFileFormat;
import io.github.astrapi69.crypt.data.factory.KeyPairFactory;
import io.github.astrapi69.crypt.data.key.PrivateKeyExtensions;
import io.github.astrapi69.file.create.FileFactory;
import io.github.astrapi69.file.search.PathFinder;

/**
 * The unit test class for the class {@link PrivateKeyReader}
 */
// the methods that take a password as text are tested for as long as they are there
@SuppressWarnings("deprecation")
public class PrivateKeyReaderTest
{

	PrivateKey actual;

	File derDir;
	File passwordProtectedPrivateKeyDerFile;
	File passwordProtectedPrivateKeyPemFile;
	File pemDir;

	File encryptedPrivateKeyFile;

	File privateKeyDerFile;
	File privateKeyPemFile;
	File privateKeyPemFile2;

	/**
	 * Sets up method will be invoked before every unit test method in this class
	 */
	@BeforeEach
	protected void setUp()
	{
		Security.addProvider(new BouncyCastleProvider());

		pemDir = new File(PathFinder.getSrcTestResourcesDir(), "pem");
		privateKeyPemFile = new File(pemDir, "private.pem");
		privateKeyPemFile2 = new File(pemDir, "private2.pem");
		passwordProtectedPrivateKeyPemFile = new File(pemDir, "pwp-private-key-pw-is-secret.pem");

		derDir = new File(PathFinder.getSrcTestResourcesDir(), "der");
		privateKeyDerFile = new File(derDir, "private.der");
		passwordProtectedPrivateKeyDerFile = new File(derDir, "pwp-private-key-pw-is-secret.der");

		encryptedPrivateKeyFile = new File(pemDir, "test.key");
	}

	/**
	 * Test method for {@link PrivateKeyReader#getPrivateKey(File)}
	 *
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 */
	@Test
	public void testGetPrivateKey() throws IOException
	{
		Optional<PrivateKey> optionalPrivateKey;
		File privateKeyFile;
		PrivateKey privateKey;
		String algorithm;

		privateKeyFile = FileFactory.newFile(
			PathFinder.getRelativePath(PathFinder.getSrcTestResourcesDir(), "der", "type"),
			"dh-pk.der");

		optionalPrivateKey = PrivateKeyReader.getPrivateKey(privateKeyFile);
		assertTrue(optionalPrivateKey.isPresent());
		privateKey = optionalPrivateKey.get();
		algorithm = privateKey.getAlgorithm();
		assertEquals(algorithm, "DH");

		privateKeyFile = FileFactory.newFile(
			PathFinder.getRelativePath(PathFinder.getSrcTestResourcesDir(), "der", "type"),
			"dsa-pk.der");

		optionalPrivateKey = PrivateKeyReader.getPrivateKey(privateKeyFile);
		assertTrue(optionalPrivateKey.isPresent());
		privateKey = optionalPrivateKey.get();
		algorithm = privateKey.getAlgorithm();
		assertEquals(algorithm, "DSA");

		privateKeyFile = FileFactory.newFile(
			PathFinder.getRelativePath(PathFinder.getSrcTestResourcesDir(), "der", "type"),
			"ec-pk.der");

		optionalPrivateKey = PrivateKeyReader.getPrivateKey(privateKeyFile);
		assertTrue(optionalPrivateKey.isPresent());
		privateKey = optionalPrivateKey.get();
		algorithm = privateKey.getAlgorithm();
		assertEquals(algorithm, "EC");

		privateKeyFile = FileFactory.newFile(
			PathFinder.getRelativePath(PathFinder.getSrcTestResourcesDir(), "der", "type"),
			"rsa-pk.der");

		optionalPrivateKey = PrivateKeyReader.getPrivateKey(privateKeyFile);
		assertTrue(optionalPrivateKey.isPresent());
		privateKey = optionalPrivateKey.get();
		algorithm = privateKey.getAlgorithm();
		assertEquals(algorithm, "RSA");

		privateKeyFile = FileFactory.newFile(
			PathFinder.getRelativePath(PathFinder.getSrcTestResourcesDir(), "der", "type"),
			"rsassa_pss-pk.der");

		optionalPrivateKey = PrivateKeyReader.getPrivateKey(privateKeyFile);
		assertTrue(optionalPrivateKey.isPresent());
		privateKey = optionalPrivateKey.get();
		algorithm = privateKey.getAlgorithm();
		assertEquals(algorithm, "RSASSA-PSS");
	}

	/**
	 * Test method for {@link PrivateKeyReader#getKeyFormat(File)}
	 */
	@Test
	public void testGetKeyFormat() throws IOException
	{
		KeyFileFormat actual;
		KeyFileFormat expected;

		actual = PrivateKeyReader.getKeyFormat(privateKeyDerFile);
		expected = KeyFileFormat.DER;
		assertEquals(actual, expected);

		actual = PrivateKeyReader.getKeyFormat(privateKeyPemFile);
		expected = KeyFileFormat.PEM;
		assertEquals(actual, expected);

		actual = PrivateKeyReader.getKeyFormat(privateKeyPemFile2);
		assertEquals(actual, expected);

		actual = PrivateKeyReader.getKeyFormat(encryptedPrivateKeyFile);
		expected = KeyFileFormat.UNKNOWN;
		assertEquals(actual, expected);

	}

	/**
	 * Test method for {@link PrivateKeyReader#isPemFormat(File)}
	 */
	@Test
	public void testIsPemFormat() throws Exception
	{
		boolean actual;
		// new scenario
		actual = PrivateKeyReader.isPemFormat(privateKeyDerFile);
		assertFalse(actual);

		// new scenario
		actual = PrivateKeyReader.isPemFormat(privateKeyPemFile);
		assertTrue(actual);
	}

	/**
	 * Test method for {@link PrivateKeyReader#isPrivateKeyPasswordProtected(File)}
	 */
	@Test
	public void testIsPrivateKeyPasswordProtected() throws Exception
	{
		boolean actual;
		PrivateKey passwordProtectedPrivateKey;
		// new scenario
		actual = PrivateKeyReader.isPrivateKeyPasswordProtected(privateKeyDerFile);
		assertFalse(actual);
		// new scenario
		// check if the pk is pwp...
		passwordProtectedPrivateKey = EncryptedPrivateKeyReader
			.readPasswordProtectedPrivateKey(passwordProtectedPrivateKeyDerFile, "secret");

		assertNotNull(passwordProtectedPrivateKey);

		actual = PrivateKeyReader.isPrivateKeyPasswordProtected(passwordProtectedPrivateKeyDerFile);
		assertTrue(actual);

		// new scenario
		passwordProtectedPrivateKey = EncryptedPrivateKeyReader
			.readPasswordProtectedPrivateKey(passwordProtectedPrivateKeyPemFile, "secret");

		assertNotNull(passwordProtectedPrivateKey);

		actual = PrivateKeyReader.isPrivateKeyPasswordProtected(passwordProtectedPrivateKeyDerFile);
		assertTrue(actual);

		// new scenario
		actual = PrivateKeyReader.isPrivateKeyPasswordProtected(privateKeyPemFile);
		assertFalse(actual);
	}

	/**
	 * Test method for {@link PrivateKeyReader#validatePrivateKey(File)}
	 */
	@Test
	public void testValidatePrivateKey() throws Exception
	{
		boolean actual;
		PrivateKey passwordProtectedPrivateKey;
		// new scenario
		actual = PrivateKeyReader.validatePrivateKey(privateKeyDerFile);
		assertTrue(actual);
		// new scenario
		// check if the pk is pwp...
		passwordProtectedPrivateKey = EncryptedPrivateKeyReader
			.readPasswordProtectedPrivateKey(passwordProtectedPrivateKeyDerFile, "secret");

		assertNotNull(passwordProtectedPrivateKey);

		actual = PrivateKeyReader.validatePrivateKey(passwordProtectedPrivateKeyDerFile);
		assertFalse(actual);

		// new scenario
		passwordProtectedPrivateKey = EncryptedPrivateKeyReader
			.readPasswordProtectedPrivateKey(passwordProtectedPrivateKeyPemFile, "secret");

		assertNotNull(passwordProtectedPrivateKey);

		actual = PrivateKeyReader.validatePrivateKey(passwordProtectedPrivateKeyDerFile);
		assertFalse(actual);

		// new scenario
		actual = PrivateKeyReader.validatePrivateKey(privateKeyPemFile);
		assertTrue(actual);
	}

	/**
	 * Test method for {@link PrivateKeyReader#validatePrivateKey(File)} when the file disappears
	 * between the pem format probe and the read of the key bytes
	 * <p>
	 * {@code validatePrivateKey} opens the file twice: once through {@code isPemFormat} and once
	 * through {@code getPrivateKey}. If the file is removed by another process in between, the
	 * second read fails with an {@link IOException}. The method must answer {@code false} in that
	 * case instead of letting the exception escape. {@link VanishingFile} reproduces exactly that
	 * race deterministically by deleting itself when its {@link java.nio.file.Path} is requested,
	 * which is the last thing that happens before the bytes are read
	 */
	@Test
	public void testValidatePrivateKeyWithFileThatDisappearsWhileReading() throws Exception
	{
		File temporaryDirectory;
		File vanishingDerFile;
		VanishingFile vanishingFile;

		temporaryDirectory = Files.createTempDirectory("vanishing-private-key").toFile();
		vanishingDerFile = new File(temporaryDirectory, "private.der");
		Files.copy(privateKeyDerFile.toPath(), vanishingDerFile.toPath());
		vanishingFile = new VanishingFile(vanishingDerFile.getAbsolutePath());

		// sanity check: the very same content validates as a private key while the file is there
		assertTrue(PrivateKeyReader.validatePrivateKey(vanishingDerFile));

		assertFalse(PrivateKeyReader.validatePrivateKey(vanishingFile));
		assertFalse(vanishingDerFile.exists());

		assertTrue(temporaryDirectory.delete());
	}

	/**
	 * Test method for {@link PrivateKeyReader#isPrivateKeyPasswordProtected(File)} when the file
	 * disappears while it is read, see
	 * {@link #testValidatePrivateKeyWithFileThatDisappearsWhileReading()}. An unreadable file is
	 * reported as password protected rather than propagating the {@link IOException}
	 */
	@Test
	public void testIsPrivateKeyPasswordProtectedWithFileThatDisappearsWhileReading()
		throws Exception
	{
		File temporaryDirectory;
		File vanishingDerFile;
		VanishingFile vanishingFile;

		temporaryDirectory = Files.createTempDirectory("vanishing-private-key").toFile();
		vanishingDerFile = new File(temporaryDirectory, "private.der");
		Files.copy(privateKeyDerFile.toPath(), vanishingDerFile.toPath());
		vanishingFile = new VanishingFile(vanishingDerFile.getAbsolutePath());

		// sanity check: the very same content is not password protected while the file is there
		assertFalse(PrivateKeyReader.isPrivateKeyPasswordProtected(vanishingDerFile));

		assertTrue(PrivateKeyReader.isPrivateKeyPasswordProtected(vanishingFile));
		assertFalse(vanishingDerFile.exists());

		assertTrue(temporaryDirectory.delete());
	}

	/**
	 * Test method for {@link PrivateKeyReader#getPrivateKey(byte[])} with an RSA private key while
	 * the Bouncy Castle provider is not registered
	 * <p>
	 * {@code getPrivateKey} probes the algorithms in the order DiffieHellman, DSA, EC, RSASSA-PSS
	 * and finally RSA. With Bouncy Castle registered, its RSASSA-PSS key factory already accepts a
	 * plain {@code rsaEncryption} key, so the RSA attempt is never reached. Without Bouncy Castle
	 * the JDK providers reject the key for every algorithm but RSA, which is a supported way to use
	 * this library and exercises the final RSA branch
	 */
	@Test
	public void testGetPrivateKeyWithRsaKeyAndWithoutBouncyCastleProvider() throws Exception
	{
		KeyPair keyPair;
		byte[] encodedPrivateKey;
		Optional<PrivateKey> optionalPrivateKey;

		keyPair = KeyPairFactory.newKeyPair(KeyPairGeneratorAlgorithm.RSA.getAlgorithm(), 2048);
		encodedPrivateKey = keyPair.getPrivate().getEncoded();

		Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
		try
		{
			optionalPrivateKey = PrivateKeyReader.getPrivateKey(encodedPrivateKey);

			assertTrue(optionalPrivateKey.isPresent());
			assertEquals("RSA", optionalPrivateKey.get().getAlgorithm());
			assertArrayEquals(encodedPrivateKey, optionalPrivateKey.get().getEncoded());
		}
		finally
		{
			Security.addProvider(new BouncyCastleProvider());
		}
	}

	/**
	 * A {@link File} that deletes the file it points to as soon as its {@link java.nio.file.Path}
	 * is requested. {@link PrivateKeyReader} probes the format with a
	 * {@link java.io.FileInputStream} built from {@link File#getPath()} and only afterwards reads
	 * the bytes through {@code Files.readAllBytes(file.toPath())}, so this makes the file vanish
	 * exactly in between
	 */
	private static final class VanishingFile extends File
	{
		private static final long serialVersionUID = 1L;

		private VanishingFile(final String pathname)
		{
			super(pathname);
		}

		@Override
		public java.nio.file.Path toPath()
		{
			final java.nio.file.Path path = super.toPath();
			super.delete();
			return path;
		}
	}

	/**
	 * Test method for {@link PrivateKeyReader#readPemFileAsBase64(File)}
	 *
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the cipher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails
	 * @throws NoSuchProviderException
	 *             is thrown if the specified provider is not registered in the security provider
	 *             list
	 */
	@Test
	public void testReadPemFileAsBase64() throws IOException, NoSuchAlgorithmException,
		InvalidKeySpecException, NoSuchProviderException
	{
		String privateKeyAsBase64String;
		String base64;

		privateKeyAsBase64String = PrivateKeyReader.readPemFileAsBase64(privateKeyPemFile);

		actual = PrivateKeyReader.readPemPrivateKey(privateKeyPemFile);

		base64 = PrivateKeyExtensions.toBase64(actual);
		assertNotNull(privateKeyAsBase64String);
		assertNotNull(base64);

		privateKeyAsBase64String = PrivateKeyReader.readPemFileAsBase64(privateKeyPemFile2);

		actual = PrivateKeyReader.readPemPrivateKey(privateKeyPemFile);

		base64 = PrivateKeyExtensions.toBase64(actual);
		assertNotNull(privateKeyAsBase64String);
		assertNotNull(base64);
	}

	/**
	 * Test method for {@link PrivateKeyReader#readPemPrivateKey(File)}
	 *
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the cipher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails
	 * @throws NoSuchProviderException
	 *             is thrown if the specified provider is not registered in the security provider
	 *             list
	 */
	@Test
	public void testReadPemPrivateKey() throws NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchProviderException, IOException
	{
		actual = PrivateKeyReader.readPemPrivateKey(privateKeyPemFile);
		assertNotNull(actual);
	}

	/**
	 * Test method for {@link PrivateKeyReader#readPemPrivateKey(File, String)}
	 *
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails
	 * @throws NoSuchProviderException
	 *             is thrown if the specified provider is not registered in the security provider
	 *             list
	 */
	@Test
	public void testReadPemPrivateKeyFileString() throws NoSuchAlgorithmException,
		InvalidKeySpecException, NoSuchProviderException, IOException
	{
		actual = PrivateKeyReader.readPemPrivateKey(privateKeyPemFile,
			KeyPairGeneratorAlgorithm.RSA.getAlgorithm());
		assertNotNull(actual);
	}

	/**
	 * Test method for {@link PrivateKeyReader#readPemPrivateKey(String, String)}
	 *
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails
	 * @throws NoSuchProviderException
	 *             is thrown if the specified provider is not registered in the security provider
	 *             list
	 */
	@Test
	public void testReadPemPrivateKeyStringString() throws IOException, NoSuchAlgorithmException,
		InvalidKeySpecException, NoSuchProviderException
	{
		String privateKeyAsBase64String;

		privateKeyAsBase64String = PrivateKeyReader.readPemFileAsBase64(privateKeyPemFile);

		actual = PrivateKeyReader.readPemPrivateKey(privateKeyAsBase64String,
			KeyPairGeneratorAlgorithm.RSA.getAlgorithm());
		assertNotNull(actual);
	}

	/**
	 * Test method for {@link PrivateKeyReader#readPemPrivateKey(String)}
	 *
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails
	 * @throws NoSuchProviderException
	 *             is thrown if the specified provider is not registered in the security provider
	 *             list
	 */
	@Test
	public void testReadPemPrivateKeyString() throws IOException, NoSuchAlgorithmException,
		InvalidKeySpecException, NoSuchProviderException
	{
		String privateKeyAsBase64String;
		privateKeyAsBase64String = PrivateKeyReader.readPemFileAsBase64(privateKeyPemFile);
		actual = PrivateKeyReader.readPemPrivateKey(privateKeyAsBase64String);
		assertNotNull(actual);
	}

	/**
	 * Test method for {@link PrivateKeyReader#readPrivateKey(File)}
	 *
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the cipher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails
	 * @throws NoSuchProviderException
	 *             is thrown if the specified provider is not registered in the security provider
	 *             list
	 */
	@Test
	public void testReadPrivateKey() throws NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchProviderException, IOException
	{
		actual = PrivateKeyReader.readPrivateKey(privateKeyDerFile);
		assertNotNull(actual);
	}

	/**
	 * Test method for {@link PrivateKeyReader#readPrivateKey(byte[])}
	 *
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the cipher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails
	 * @throws NoSuchProviderException
	 *             is thrown if the specified provider is not registered in the security provider
	 *             list
	 */
	@Test
	public void testReadPrivateKeyFromByteArray() throws NoSuchAlgorithmException,
		InvalidKeySpecException, NoSuchProviderException, IOException
	{
		actual = PrivateKeyReader.readPrivateKey(Files.readAllBytes(privateKeyDerFile.toPath()));
		assertNotNull(actual);
	}

	/**
	 * Test method for {@link PrivateKeyReader#readPrivateKey(File, String)}
	 *
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the cipher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails
	 */
	@Test
	public void testReadPrivateKeyFromFileWithAlgorithm()
		throws NoSuchAlgorithmException, InvalidKeySpecException, IOException
	{
		actual = PrivateKeyReader.readPrivateKey(privateKeyDerFile,
			KeyPairGeneratorAlgorithm.RSA.getAlgorithm());
		assertNotNull(actual);
	}

	/**
	 * Test method for {@link PrivateKeyReader#getPrivateKey(File)} for an invalid file
	 *
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 */
	@Test
	public void testGetPrivateKeyInvalidFile() throws IOException
	{
		File invalidFile = new File("invalid-file.der");
		assertThrows(FileNotFoundException.class,
			() -> PrivateKeyReader.readPrivateKey(invalidFile));
	}

	/**
	 * Test method for {@link PrivateKeyReader#readPrivateKey(File)} with invalid algorithm
	 */
	@Test
	public void testReadPrivateKeyInvalidAlgorithm()
	{
		byte[] invalidKeyBytes = new byte[0];
		assertThrows(NoSuchAlgorithmException.class, () -> {
			PrivateKeyReader.readPrivateKey(invalidKeyBytes, "InvalidAlgorithm");
		});
	}

	/**
	 * Test method for {@link PrivateKeyReader#readPrivateKey(File)} with empty byte array
	 */
	@Test
	public void testReadPrivateKeyEmptyByteArray()
	{
		assertThrows(InvalidKeySpecException.class, () -> {
			byte[] emptyKeyBytes = new byte[0];
			PrivateKeyReader.readPrivateKey(emptyKeyBytes,
				KeyPairGeneratorAlgorithm.RSA.getAlgorithm());
		});
	}

	/**
	 * Test method for {@link PrivateKeyReader} with {@link BeanTester}
	 */
	@Test
	public void testWithBeanTester()
	{
		final BeanTester beanTester = new BeanTester();
		beanTester.testBean(PrivateKeyReader.class);
	}
}
