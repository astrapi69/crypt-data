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

import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileReader;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Security;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import java.util.logging.Level;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.EncryptedPrivateKeyInfo;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PBEParameter;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCS12PBEParams;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.openssl.PEMDecryptorProvider;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMException;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JcePEMDecryptorProviderBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.pkcs.PKCSException;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEInputDecryptorProviderBuilder;

import io.github.astrapi69.crypt.api.provider.SecurityProvider;
import io.github.astrapi69.crypt.data.factory.CipherFactory;
import io.github.astrapi69.crypt.data.factory.KeySpecFactory;
import io.github.astrapi69.crypt.data.secret.PasswordBasedKey;
import lombok.extern.java.Log;

/**
 * The class {@link EncryptedPrivateKeyReader} is a utility class for reading encrypted private keys
 * that are protected with a password
 */
@Log
public final class EncryptedPrivateKeyReader
{

	/**
	 * The most iterations of its password-based encryption a key file in DER form may name. The
	 * file names its own count and the key is derived with it before the password can be checked,
	 * so the count is bounded, whichever provider serves the scheme. The bound is the one Bouncy
	 * Castle 1.87 sets for its own password-based schemes
	 * ({@code org.bouncycastle.pbe.max_iteration_count}), far above the counts key files are
	 * written with
	 */
	public static final int MAXIMUM_ITERATION_COUNT = 10_000_000;

	/**
	 * The PBES1 schemes of PKCS#5, whose parameters are a salt and an iteration count
	 */
	private static final Set<ASN1ObjectIdentifier> PBES1_SCHEMES = Set.of(
		PKCSObjectIdentifiers.pbeWithMD2AndDES_CBC, PKCSObjectIdentifiers.pbeWithMD2AndRC2_CBC,
		PKCSObjectIdentifiers.pbeWithMD5AndDES_CBC, PKCSObjectIdentifiers.pbeWithMD5AndRC2_CBC,
		PKCSObjectIdentifiers.pbeWithSHA1AndDES_CBC, PKCSObjectIdentifiers.pbeWithSHA1AndRC2_CBC);

	private EncryptedPrivateKeyReader()
	{
	}

	/**
	 * Reads from the given {@link File} that contains the password protected {@link KeyPair} and
	 * returns it
	 *
	 * @param encryptedPrivateKeyFile
	 *            the file that contains the password protected {@link KeyPair}
	 * @param password
	 *            the password
	 * @return the key pair
	 * @throws FileNotFoundException
	 *             is thrown if the file not found
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws PEMException
	 *             is thrown if an error occurs on read the pem file
	 * @throws PKCSException
	 *             is thrown if an error occurs on read the key file
	 * @deprecated a {@link String} cannot be overwritten once it is not needed any more; use
	 *             {@link #getKeyPair(File, char[])}, which takes the password as characters
	 */
	@Deprecated(since = "13.5")
	public static KeyPair getKeyPair(final File encryptedPrivateKeyFile, final String password)
		throws FileNotFoundException, IOException, PEMException, PKCSException
	{
		return getKeyPair(encryptedPrivateKeyFile, charactersOf(password));
	}

	/**
	 * Reads from the given {@link File} that contains the password protected {@link KeyPair} and
	 * returns it
	 *
	 * @param encryptedPrivateKeyFile
	 *            the file that contains the password protected {@link KeyPair}
	 * @param password
	 *            the password, which is left as it is given
	 * @return the key pair
	 * @throws FileNotFoundException
	 *             is thrown if the file not found
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws PEMException
	 *             is thrown if an error occurs on read the pem file
	 * @throws PKCSException
	 *             is thrown if an error occurs on read the key file
	 */
	public static KeyPair getKeyPair(final File encryptedPrivateKeyFile, final char[] password)
		throws FileNotFoundException, IOException, PEMException, PKCSException
	{
		Object pemObject;
		try (PEMParser pemParser = new PEMParser(new FileReader(encryptedPrivateKeyFile)))
		{
			pemObject = pemParser.readObject();
		}

		JcaPEMKeyConverter keyConverter = new JcaPEMKeyConverter()
			.setProvider(SecurityProvider.BC.name());
		KeyPair keyPair;
		if (pemObject instanceof PEMEncryptedKeyPair)
		{
			PEMDecryptorProvider decryptorProvider = new JcePEMDecryptorProviderBuilder()
				.setProvider(SecurityProvider.BC.name())
				.build(Objects.requireNonNull(password, "a password is required"));
			keyPair = keyConverter
				.getKeyPair(((PEMEncryptedKeyPair)pemObject).decryptKeyPair(decryptorProvider));
		}
		else if (pemObject instanceof PEMKeyPair)
		{
			keyPair = keyConverter.getKeyPair((PEMKeyPair)pemObject);
		}
		else if (pemObject instanceof PKCS8EncryptedPrivateKeyInfo)
		{
			PKCS8EncryptedPrivateKeyInfo encryptedInfo = (PKCS8EncryptedPrivateKeyInfo)pemObject;
			PrivateKey privateKey = keyConverter.getPrivateKey(
				encryptedInfo.decryptPrivateKeyInfo(new JcePKCSPBEInputDecryptorProviderBuilder()
					.setProvider(SecurityProvider.BC.name())
					.build(Objects.requireNonNull(password, "a password is required"))));
			keyPair = new KeyPair(null, privateKey); // No public key available in this case
		}
		else if (pemObject == null)
		{
			throw new PEMException(
				"No PEM object found in file: " + encryptedPrivateKeyFile.getAbsolutePath());
		}
		else
		{
			throw new PEMException("Invalid PEM object type: " + pemObject.getClass().getName());
		}
		return keyPair;
	}

	/**
	 * The characters of the given password; a file that needs no password is read without one, so
	 * no password stays none
	 *
	 * @param password
	 *            the password, may be null
	 * @return its characters or null if there is no password
	 */
	static char[] charactersOf(final String password)
	{
		return password == null ? null : password.toCharArray();
	}

	/**
	 * Reads the given byte array that contains a password protected private key
	 *
	 * @param encryptedPrivateKeyBytes
	 *            the password protected private key as the byte array
	 * @param password
	 *            the password
	 * @param algorithm
	 *            the algorithm
	 * @return the {@link PrivateKey} object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails
	 * @deprecated a {@link String} cannot be overwritten once it is not needed any more; use
	 *             {@link #readPasswordProtectedPrivateKey(byte[], char[], String)}, which takes the
	 *             password as characters
	 */
	@Deprecated(since = "13.5")
	public static PrivateKey readPasswordProtectedPrivateKey(final byte[] encryptedPrivateKeyBytes,
		final String password, final String algorithm)
		throws IOException, NoSuchAlgorithmException, NoSuchPaddingException,
		InvalidKeySpecException, InvalidKeyException, InvalidAlgorithmParameterException
	{
		return newPrivateKey(
			decryptToPkcs8(encryptedPrivateKeyBytes, () -> KeySpecFactory.newPBEKeySpec(password)),
			algorithm);
	}

	/**
	 * Reads the given byte array that contains a password protected private key
	 *
	 * @param encryptedPrivateKeyBytes
	 *            the password protected private key as the byte array
	 * @param password
	 *            the password, which is left as it is given
	 * @param algorithm
	 *            the algorithm
	 * @return the {@link PrivateKey} object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails
	 */
	public static PrivateKey readPasswordProtectedPrivateKey(final byte[] encryptedPrivateKeyBytes,
		final char[] password, final String algorithm)
		throws IOException, NoSuchAlgorithmException, NoSuchPaddingException,
		InvalidKeySpecException, InvalidKeyException, InvalidAlgorithmParameterException
	{
		return newPrivateKey(
			decryptToPkcs8(encryptedPrivateKeyBytes, () -> KeySpecFactory.newPBEKeySpec(password)),
			algorithm);
	}

	/**
	 * Reads the given byte array with a password protected private key and returns the
	 * {@link PrivateKey} object, of whatever algorithm the key inside it was made with
	 *
	 * @param encryptedPrivateKeyBytes
	 *            the byte array with the password protected private key
	 * @param password
	 *            the password
	 * @return the {@link PrivateKey} object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if the password is wrong or no key can be built from what was decrypted
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails
	 * @deprecated a {@link String} cannot be overwritten once it is not needed any more; use
	 *             {@link #readPasswordProtectedPrivateKey(byte[], char[])}, which takes the
	 *             password as characters
	 */
	@Deprecated(since = "13.5")
	public static PrivateKey readPasswordProtectedPrivateKey(final byte[] encryptedPrivateKeyBytes,
		final String password) throws IOException, NoSuchAlgorithmException, NoSuchPaddingException,
		InvalidKeySpecException, InvalidKeyException, InvalidAlgorithmParameterException
	{
		return newPrivateKey(
			decryptToPkcs8(encryptedPrivateKeyBytes, () -> KeySpecFactory.newPBEKeySpec(password)));
	}

	/**
	 * Reads the given byte array with a password protected private key and returns the
	 * {@link PrivateKey} object, of whatever algorithm the key inside it was made with
	 *
	 * @param encryptedPrivateKeyBytes
	 *            the byte array with the password protected private key
	 * @param password
	 *            the password, which is left as it is given
	 * @return the {@link PrivateKey} object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if the password is wrong or no key can be built from what was decrypted
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails
	 */
	public static PrivateKey readPasswordProtectedPrivateKey(final byte[] encryptedPrivateKeyBytes,
		final char[] password) throws IOException, NoSuchAlgorithmException, NoSuchPaddingException,
		InvalidKeySpecException, InvalidKeyException, InvalidAlgorithmParameterException
	{
		return newPrivateKey(
			decryptToPkcs8(encryptedPrivateKeyBytes, () -> KeySpecFactory.newPBEKeySpec(password)));
	}

	/**
	 * Builds the {@link PrivateKey} object of the given algorithm from what was decrypted
	 *
	 * @param pkcs8KeySpec
	 *            the PKCS#8 structure that was decrypted
	 * @param algorithm
	 *            the algorithm
	 * @return the {@link PrivateKey} object
	 * @throws NoSuchAlgorithmException
	 *             is thrown if there is no such algorithm
	 * @throws InvalidKeySpecException
	 *             is thrown if no key of this algorithm can be built from what was decrypted
	 */
	private static PrivateKey newPrivateKey(final PKCS8EncodedKeySpec pkcs8KeySpec,
		final String algorithm) throws NoSuchAlgorithmException, InvalidKeySpecException
	{
		return KeyFactory.getInstance(algorithm).generatePrivate(pkcs8KeySpec);
	}

	/**
	 * Builds the {@link PrivateKey} object from what was decrypted, of whatever algorithm it names
	 *
	 * @param pkcs8KeySpec
	 *            the PKCS#8 structure that was decrypted
	 * @return the {@link PrivateKey} object
	 * @throws InvalidKeySpecException
	 *             is thrown if no key can be built from what was decrypted
	 */
	private static PrivateKey newPrivateKey(final PKCS8EncodedKeySpec pkcs8KeySpec)
		throws InvalidKeySpecException
	{
		try
		{
			// what comes out of the decryption is a pkcs#8 structure, which names its own
			// algorithm. It used to be guessed at instead, from a list of four that left out the
			// edwards and montgomery families (issue #24)
			return newKeyConverter()
				.getPrivateKey(PrivateKeyInfo.getInstance(pkcs8KeySpec.getEncoded()));
		}
		catch (IllegalArgumentException | IOException noKeyInThere)
		{
			throw new InvalidKeySpecException(
				"What was decrypted is no private key structure: " + noKeyInThere.getMessage(),
				noKeyInThere);
		}
	}

	/**
	 * Bouncy Castle builds the key where it is registered, and the providers that are there do so
	 * where it is not
	 *
	 * @return the converter
	 */
	private static JcaPEMKeyConverter newKeyConverter()
	{
		final JcaPEMKeyConverter converter = new JcaPEMKeyConverter();
		return Security.getProvider(SecurityProvider.BC.name()) == null
			? converter
			: converter.setProvider(SecurityProvider.BC.name());
	}

	/**
	 * Decrypts the given password protected private key bytes and returns the PKCS#8 structure that
	 * was sealed in them
	 *
	 * @param encryptedPrivateKeyBytes
	 *            the byte array with the password protected private key
	 * @param passwordKeySpec
	 *            makes the key specification of the password when it is needed, so that no copy of
	 *            the password is made for bytes that hold no protected private key
	 * @return the {@link PKCS8EncodedKeySpec} object that was decrypted
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if the password is wrong
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails
	 */
	private static PKCS8EncodedKeySpec decryptToPkcs8(final byte[] encryptedPrivateKeyBytes,
		final Supplier<KeySpec> passwordKeySpec)
		throws IOException, NoSuchAlgorithmException, NoSuchPaddingException,
		InvalidKeySpecException, InvalidKeyException, InvalidAlgorithmParameterException
	{
		final EncryptedPrivateKeyInfo encryptedPrivateKeyInfo = readEncryptedPrivateKeyInfo(
			encryptedPrivateKeyBytes);
		requireBoundedIterationCount(encryptedPrivateKeyBytes);
		final String algName = encryptedPrivateKeyInfo.getAlgName();
		final Cipher cipher = CipherFactory.newCipher(algName);
		try (
			PasswordBasedKey passwordBasedKey = PasswordBasedKey.of(passwordKeySpec.get(), algName))
		{
			cipher.init(Cipher.DECRYPT_MODE, passwordBasedKey.secretKey(),
				encryptedPrivateKeyInfo.getAlgParameters());
		}
		try
		{
			// the cipher is run here rather than through getKeySpec(Cipher), which checks the
			// decrypted bytes against what the jdk recognises as a key and refuses a
			// diffie-hellman key with "Cannot retrieve the PKCS8EncodedKeySpec". Whether the bytes
			// are a key is decided where the key is built, by whoever asked for it
			return new PKCS8EncodedKeySpec(
				cipher.doFinal(encryptedPrivateKeyInfo.getEncryptedData()));
		}
		catch (IllegalBlockSizeException | BadPaddingException wrongPassword)
		{
			throw new InvalidKeySpecException(
				"The password does not open this key: " + wrongPassword.getMessage(),
				wrongPassword);
		}
	}

	/**
	 * Refuses a key file whose password-based encryption names an iteration count outside 1 to
	 * {@link #MAXIMUM_ITERATION_COUNT}, or a scheme whose count this reader cannot read
	 *
	 * @param encryptedPrivateKeyBytes
	 *            the DER encoded EncryptedPrivateKeyInfo
	 * @throws InvalidAlgorithmParameterException
	 *             if the count is outside the bound, or the scheme or its parameters cannot be read
	 */
	private static void requireBoundedIterationCount(final byte[] encryptedPrivateKeyBytes)
		throws InvalidAlgorithmParameterException
	{
		requireWithinTheBound(iterationCountOf(encryptedPrivateKeyBytes));
	}

	/**
	 * Reads the DER encoded EncryptedPrivateKeyInfo, and answers a file that is refused while it is
	 * read because of its iteration count the way {@link #requireBoundedIterationCount(byte[])}
	 * does.
	 * <p>
	 * The JDK builds the scheme's parameters while it reads the file, with the provider that has
	 * them, and a provider may bound the count there itself: Bouncy Castle from 1.87 on refuses a
	 * PKCS#12 count above its own bound with an {@link IOException}, before this reader's check is
	 * reached. Which exception a count outside the bound gets must not depend on the provider's
	 * version, so the count is read from the file then, and one outside the bound is refused as
	 * everywhere else; any other failure of the read stays the {@link IOException} it was
	 *
	 * @param encryptedPrivateKeyBytes
	 *            the DER encoded EncryptedPrivateKeyInfo
	 * @return the {@link EncryptedPrivateKeyInfo} read
	 * @throws IOException
	 *             if the file cannot be read for another reason than its iteration count
	 * @throws InvalidAlgorithmParameterException
	 *             if the read fails and the file names a count outside the bound
	 */
	private static EncryptedPrivateKeyInfo readEncryptedPrivateKeyInfo(
		final byte[] encryptedPrivateKeyBytes)
		throws IOException, InvalidAlgorithmParameterException
	{
		try
		{
			return new EncryptedPrivateKeyInfo(encryptedPrivateKeyBytes);
		}
		catch (IOException refusedWhileRead)
		{
			final BigInteger iterationCount;
			try
			{
				iterationCount = iterationCountOf(encryptedPrivateKeyBytes);
			}
			catch (InvalidAlgorithmParameterException noCountToRead)
			{
				// the file names no count this reader can read, so the count is not why the read
				// failed: the failure of the read is the answer
				throw refusedWhileRead;
			}
			requireWithinTheBound(iterationCount);
			throw refusedWhileRead;
		}
	}

	/**
	 * Refuses an iteration count outside 1 to {@link #MAXIMUM_ITERATION_COUNT}
	 *
	 * @param iterationCount
	 *            the count a key file names
	 * @throws InvalidAlgorithmParameterException
	 *             if the count is outside the bound
	 */
	private static void requireWithinTheBound(final BigInteger iterationCount)
		throws InvalidAlgorithmParameterException
	{
		if (iterationCount.signum() <= 0
			|| iterationCount.compareTo(BigInteger.valueOf(MAXIMUM_ITERATION_COUNT)) > 0)
		{
			throw new InvalidAlgorithmParameterException("The key file asks for " + iterationCount
				+ " iterations of its password-based encryption; 1 to " + MAXIMUM_ITERATION_COUNT
				+ " are allowed");
		}
	}

	/**
	 * The iteration count a DER encoded EncryptedPrivateKeyInfo names, read from its algorithm
	 * identifier for the PKCS#12 schemes, the PBES1 schemes and PBES2 with PBKDF2
	 *
	 * @param encryptedPrivateKeyBytes
	 *            the DER encoded EncryptedPrivateKeyInfo
	 * @return the iteration count the file names
	 * @throws InvalidAlgorithmParameterException
	 *             if the scheme is none of these, or its parameters cannot be read
	 *             <p>
	 *             PBES2 parameters are read as PBKDF2's: the JDK reads a PBES2 file only with
	 *             PBKDF2 and refuses any other key derivation while it reads the file, before this
	 *             method sees it, and parameters that are no PBKDF2 parameters are refused here as
	 *             unreadable
	 */
	private static BigInteger iterationCountOf(final byte[] encryptedPrivateKeyBytes)
		throws InvalidAlgorithmParameterException
	{
		final AlgorithmIdentifier scheme;
		try
		{
			scheme = org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo
				.getInstance(encryptedPrivateKeyBytes).getEncryptionAlgorithm();
			final ASN1ObjectIdentifier schemeId = scheme.getAlgorithm();
			if (schemeId.on(PKCSObjectIdentifiers.pkcs_12PbeIds))
			{
				return PKCS12PBEParams.getInstance(scheme.getParameters()).getIterations();
			}
			if (PBES1_SCHEMES.contains(schemeId))
			{
				return PBEParameter.getInstance(scheme.getParameters()).getIterationCount();
			}
			if (PKCSObjectIdentifiers.id_PBES2.equals(schemeId))
			{
				return PBKDF2Params.getInstance(PBES2Parameters.getInstance(scheme.getParameters())
					.getKeyDerivationFunc().getParameters()).getIterationCount();
			}
		}
		catch (IllegalArgumentException | IllegalStateException unreadable)
		{
			throw new InvalidAlgorithmParameterException(
				"The parameters of the key file's password-based encryption cannot be read: "
					+ unreadable.getMessage(),
				unreadable);
		}
		throw new InvalidAlgorithmParameterException("The key file is encrypted with "
			+ scheme.getAlgorithm() + ", a scheme whose iteration count this reader does not read");
	}

	/**
	 * Reads the given {@link File} that contains a password protected private key, in PEM or in
	 * DER, and returns the {@link PrivateKey} object; it never returns null (#24)
	 * <p>
	 * Implementation note: the throws clause is wider than it was until 12.0.0, which declared only
	 * {@code OperatorCreationException} and {@code PKCSException}. Widening it was a source
	 * breaking change and it broke mystic-crypt-ui, whose two call sites handled the old pair. It
	 * is not narrowed again: the caller adapted, with a single
	 * {@code catch (IOException | GeneralSecurityException)}, and a catch for an exception that is
	 * no longer declared does not compile - so taking the clause back would break the same caller a
	 * second time, in the other direction. Narrow it only together with every known caller, in one
	 * step, never on its own.
	 *
	 * @param encryptedPrivateKeyFile
	 *            the file that contains the password protected private key
	 * @param password
	 *            the password
	 * @return the {@link PrivateKey} object
	 * @throws OperatorCreationException
	 *             is thrown if an error occurs on the operator creation
	 * @throws PKCSException
	 *             is thrown if an error occurs on read the key file
	 * @throws IOException
	 *             is thrown if the file cannot be read
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if the password is wrong or no key can be built from what was decrypted
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails
	 * @deprecated a {@link String} cannot be overwritten once it is not needed any more; use
	 *             {@link #readPasswordProtectedPrivateKey(File, char[])}, which takes the password
	 *             as characters
	 */
	@Deprecated(since = "13.5")
	public static PrivateKey readPasswordProtectedPrivateKey(final File encryptedPrivateKeyFile,
		final String password) throws OperatorCreationException, PKCSException, IOException,
		NoSuchAlgorithmException, NoSuchPaddingException, InvalidKeySpecException,
		InvalidKeyException, InvalidAlgorithmParameterException
	{
		// this used to be getPrivateKey(...).orElse(null): a walk over rsa, diffie-hellman, dsa and
		// ec that left out the edwards and montgomery families, and turned running out of guesses
		// into a null - the same answer a wrong password and a file holding no key at all gave, so
		// the three could not be told apart (issue #24)
		if (PrivateKeyReader.isPemFormat(encryptedPrivateKeyFile))
		{
			return getKeyPair(encryptedPrivateKeyFile, password).getPrivate();
		}
		return readPasswordProtectedPrivateKey(Files.readAllBytes(encryptedPrivateKeyFile.toPath()),
			password);
	}

	/**
	 * Reads the given {@link File} that contains a password protected private key, in PEM or in
	 * DER, and returns the {@link PrivateKey} object; it never returns null (#24)
	 *
	 * @param encryptedPrivateKeyFile
	 *            the file that contains the password protected private key
	 * @param password
	 *            the password, which is left as it is given
	 * @return the {@link PrivateKey} object
	 * @throws OperatorCreationException
	 *             is thrown if an error occurs on the operator creation
	 * @throws PKCSException
	 *             is thrown if an error occurs on read the key file
	 * @throws IOException
	 *             is thrown if the file cannot be read
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if the password is wrong or no key can be built from what was decrypted
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails
	 */
	public static PrivateKey readPasswordProtectedPrivateKey(final File encryptedPrivateKeyFile,
		final char[] password) throws OperatorCreationException, PKCSException, IOException,
		NoSuchAlgorithmException, NoSuchPaddingException, InvalidKeySpecException,
		InvalidKeyException, InvalidAlgorithmParameterException
	{
		if (PrivateKeyReader.isPemFormat(encryptedPrivateKeyFile))
		{
			return getKeyPair(encryptedPrivateKeyFile, password).getPrivate();
		}
		return readPasswordProtectedPrivateKey(Files.readAllBytes(encryptedPrivateKeyFile.toPath()),
			password);
	}

	/**
	 * Gets an {@link Optional} with the password protected private key from the given file. If it
	 * does not match the optional is empty
	 *
	 * @param encryptedPrivateKeyFile
	 *            the file that contains the password protected private key
	 * @param password
	 *            the password
	 * @return the {@link Optional} object with the password protected private key from the given
	 *         file or an empty {@link Optional} object if it does not match
	 * @throws OperatorCreationException
	 *             is thrown if an error occurs on the operator creation
	 * @throws PKCSException
	 *             is thrown if an error occurs on read the key file
	 * @deprecated a {@link String} cannot be overwritten once it is not needed any more; use
	 *             {@link #getPrivateKey(File, char[])}, which takes the password as characters
	 */
	@Deprecated(since = "13.5")
	public static Optional<PrivateKey> getPrivateKey(final File encryptedPrivateKeyFile,
		final String password) throws OperatorCreationException, PKCSException
	{
		try
		{
			return Optional.of(readPasswordProtectedPrivateKey(encryptedPrivateKeyFile, password));
		}
		catch (IOException | NoSuchAlgorithmException | NoSuchPaddingException
			| InvalidKeySpecException | InvalidKeyException
			| InvalidAlgorithmParameterException reason)
		{
			return cannotBeOpened(encryptedPrivateKeyFile, reason);
		}
	}

	/**
	 * Gets an {@link Optional} with the password protected private key from the given file. If it
	 * does not match the optional is empty
	 *
	 * @param encryptedPrivateKeyFile
	 *            the file that contains the password protected private key
	 * @param password
	 *            the password, which is left as it is given
	 * @return the {@link Optional} object with the password protected private key from the given
	 *         file or an empty {@link Optional} object if it does not match
	 * @throws OperatorCreationException
	 *             is thrown if an error occurs on the operator creation
	 * @throws PKCSException
	 *             is thrown if an error occurs on read the key file
	 */
	public static Optional<PrivateKey> getPrivateKey(final File encryptedPrivateKeyFile,
		final char[] password) throws OperatorCreationException, PKCSException
	{
		try
		{
			return Optional.of(readPasswordProtectedPrivateKey(encryptedPrivateKeyFile, password));
		}
		catch (IOException | NoSuchAlgorithmException | NoSuchPaddingException
			| InvalidKeySpecException | InvalidKeyException
			| InvalidAlgorithmParameterException reason)
		{
			return cannotBeOpened(encryptedPrivateKeyFile, reason);
		}
	}

	/**
	 * Notes why a file could not be opened, and answers with the empty {@link Optional}
	 *
	 * @param encryptedPrivateKeyFile
	 *            the file that could not be opened
	 * @param reason
	 *            why it could not be opened
	 * @return the empty {@link Optional}
	 */
	private static Optional<PrivateKey> cannotBeOpened(final File encryptedPrivateKeyFile,
		final Exception reason)
	{
		// the empty optional is this method's way of saying so; the reason is kept for anyone
		// who turns the log up rather than thrown, because the caller asked for an optional
		log.log(Level.FINE, "The file '" + encryptedPrivateKeyFile
			+ "' could not be opened as a password protected private key", reason);
		return Optional.empty();
	}

	/**
	 * Reads from the given {@link File} that contains the password protected private key and
	 * returns it
	 *
	 * @param encryptedPrivateKeyFile
	 *            the file that contains the password protected private key
	 * @param password
	 *            the password
	 * @param algorithm
	 *            the algorithm
	 * @return the {@link PrivateKey} object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails
	 * @throws PKCSException
	 *             is thrown if an error occurs on read the key file
	 * @deprecated a {@link String} cannot be overwritten once it is not needed any more; use
	 *             {@link #readPasswordProtectedPrivateKey(File, char[], String)}, which takes the
	 *             password as characters
	 */
	@Deprecated(since = "13.5")
	public static PrivateKey readPasswordProtectedPrivateKey(final File encryptedPrivateKeyFile,
		final String password, final String algorithm) throws IOException, NoSuchAlgorithmException,
		NoSuchPaddingException, InvalidKeySpecException, InvalidKeyException,
		InvalidAlgorithmParameterException, PKCSException
	{
		if (PrivateKeyReader.isPemFormat(encryptedPrivateKeyFile))
		{
			return getKeyPair(encryptedPrivateKeyFile, password).getPrivate();
		}
		return readPasswordProtectedPrivateKey(Files.readAllBytes(encryptedPrivateKeyFile.toPath()),
			password, algorithm);
	}

	/**
	 * Reads from the given {@link File} that contains the password protected private key and
	 * returns it
	 *
	 * @param encryptedPrivateKeyFile
	 *            the file that contains the password protected private key
	 * @param password
	 *            the password, which is left as it is given
	 * @param algorithm
	 *            the algorithm
	 * @return the {@link PrivateKey} object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails
	 * @throws PKCSException
	 *             is thrown if an error occurs on read the key file
	 */
	public static PrivateKey readPasswordProtectedPrivateKey(final File encryptedPrivateKeyFile,
		final char[] password, final String algorithm) throws IOException, NoSuchAlgorithmException,
		NoSuchPaddingException, InvalidKeySpecException, InvalidKeyException,
		InvalidAlgorithmParameterException, PKCSException
	{
		if (PrivateKeyReader.isPemFormat(encryptedPrivateKeyFile))
		{
			return getKeyPair(encryptedPrivateKeyFile, password).getPrivate();
		}
		return readPasswordProtectedPrivateKey(Files.readAllBytes(encryptedPrivateKeyFile.toPath()),
			password, algorithm);
	}
}
