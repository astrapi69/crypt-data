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

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.StringReader;
import java.io.StringWriter;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.util.Objects;
import java.util.Optional;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.openssl.PEMDecryptorProvider;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JcePEMDecryptorProviderBuilder;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;
import org.bouncycastle.util.io.pem.PemWriter;

import io.github.astrapi69.crypt.api.algorithm.Algorithm;
import io.github.astrapi69.crypt.api.key.PemType;
import io.github.astrapi69.crypt.api.provider.SecurityProvider;
import lombok.NonNull;

/**
 * The class {@link PemObjectReader} is a utility class for reading {@link PemObject} from a file
 */
public final class PemObjectReader
{
	private PemObjectReader()
	{
	}

	/**
	 * Gets the pem object
	 *
	 * @param file
	 *            the file
	 * @return the pem object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 */
	public static PemObject getPemObject(final @NonNull File file) throws IOException
	{
		PemObject pemObject;
		try (PemReader pemReader = new PemReader(new InputStreamReader(new FileInputStream(file))))
		{
			pemObject = pemReader.readPemObject();
		}
		return pemObject;
	}

	/**
	 * Gets the pem object from the given pem string
	 *
	 * @param pemString
	 *            the pem as string
	 * @return the pem object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 */
	public static PemObject getPemObject(final @NonNull String pemString) throws IOException
	{
		PemObject pemObject;
		try (PemReader pemReader = new PemReader(
			new InputStreamReader(new ByteArrayInputStream(pemString.getBytes()))))
		{
			pemObject = pemReader.readPemObject();
		}
		return pemObject;
	}

	/**
	 * Checks if the given File contains a pem object
	 *
	 * @param file
	 *            the file
	 * @return true if the file contains a pem object otherwise false
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 */
	public static boolean isPemObject(final @NonNull File file) throws IOException
	{
		return getPemObject(file) != null;
	}

	/**
	 * Reads the given {@link File}( in *.pem format) that contains a key in pem format
	 *
	 * @param keyFile
	 *            the key in pem format
	 * @return the key object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 */
	public static Object readPemKeyObject(final @NonNull File keyFile) throws IOException
	{
		try (PEMParser pemParser = new PEMParser(
			new InputStreamReader(new FileInputStream(keyFile))))
		{
			return pemParser.readObject();
		}
	}

	/**
	 * Reads the given {@link File}( in *.pem format) that contains a password protected private key
	 *
	 * @param keyFile
	 *            the file with the password protected private key
	 * @param password
	 *            the password
	 * @return the {@link PrivateKey} object, or an empty {@link Optional} if the given file holds
	 *         no key that is protected in the older format of OpenSSL
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @deprecated a {@link String} cannot be overwritten once it is not needed any more; use
	 *             {@link #readPemPrivateKey(File, char[])}, which takes the password as characters
	 */
	@Deprecated(since = "13.5")
	public static Optional<PrivateKey> readPemPrivateKey(final @NonNull File keyFile,
		String password) throws IOException
	{
		return readPemPrivateKey(keyFile, EncryptedPrivateKeyReader.charactersOf(password));
	}

	/**
	 * Reads the given {@link File}( in *.pem format) that contains a password protected private key
	 *
	 * @param keyFile
	 *            the file with the password protected private key
	 * @param password
	 *            the password, which is left as it is given
	 * @return the {@link PrivateKey} object, or an empty {@link Optional} if the given file holds
	 *         no key that is protected in the older format of OpenSSL
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 */
	public static Optional<PrivateKey> readPemPrivateKey(final @NonNull File keyFile,
		final char[] password) throws IOException
	{
		Object pemKeyObject = readPemKeyObject(keyFile);
		if (pemKeyObject instanceof PEMEncryptedKeyPair encryptedKeyPair)
		{
			PEMDecryptorProvider pemDecryptorProvider = new JcePEMDecryptorProviderBuilder()
				.build(Objects.requireNonNull(password, "a password is required"));
			PEMKeyPair pemKeyPair = encryptedKeyPair.decryptKeyPair(pemDecryptorProvider);

			JcaPEMKeyConverter converter = new JcaPEMKeyConverter()
				.setProvider(SecurityProvider.BC.name());
			return Optional.of(converter.getPrivateKey(pemKeyPair.getPrivateKeyInfo()));
		}
		return Optional.empty();
	}

	/**
	 * Reads the given {@link File}( in *.pem format) that contains private key, of whatever
	 * algorithm it was made with
	 * <p>
	 * A pkcs#8 file names its algorithm in its algorithm identifier and a traditional file names it
	 * in its header, so the algorithm is read from the file rather than assumed. It used to be
	 * taken as RSA, which made every ec, dsa or edwards key unreadable and had
	 * {@code PrivateKeyReader#validatePrivateKey} call a perfectly valid key invalid (issue #14).
	 *
	 * @param keyPemFile
	 *            the file with the private key ( in *.pem format)
	 * @return the {@link PrivateKey} object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if the given file holds no private key that can be read without a
	 *             password
	 * @throws NoSuchProviderException
	 *             is thrown if the specified provider is not registered in the security provider
	 *             list
	 */
	public static PrivateKey readPemPrivateKey(final @NonNull File keyPemFile) throws IOException,
		NoSuchAlgorithmException, InvalidKeySpecException, NoSuchProviderException
	{
		return toPrivateKey(readPemKeyObject(keyPemFile),
			"The file '" + keyPemFile.getAbsolutePath() + "'");
	}

	/**
	 * Reads the given {@link String} in *.pem format and returns the {@link PrivateKey} object, of
	 * whatever algorithm it was made with
	 *
	 * @param privateKeyAsPem
	 *            the whole pem document, headers included
	 * @return the {@link PrivateKey} object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws InvalidKeySpecException
	 *             is thrown if the given text holds no private key that can be read without a
	 *             password
	 */
	public static PrivateKey readPemPrivateKey(final @NonNull String privateKeyAsPem)
		throws IOException, InvalidKeySpecException
	{
		try (PEMParser pemParser = new PEMParser(new StringReader(privateKeyAsPem)))
		{
			return toPrivateKey(pemParser.readObject(), "The given pem text");
		}
	}

	/**
	 * Builds the {@link PrivateKey} object from what the pem parser made of a document
	 *
	 * @param pemKeyObject
	 *            what the pem parser returned, may be null
	 * @param source
	 *            what to call the document in the failure message
	 * @return the {@link PrivateKey} object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws InvalidKeySpecException
	 *             is thrown if the given object is no private key that can be read without a
	 *             password
	 */
	private static PrivateKey toPrivateKey(final Object pemKeyObject, final String source)
		throws IOException, InvalidKeySpecException
	{
		JcaPEMKeyConverter converter = new JcaPEMKeyConverter()
			.setProvider(SecurityProvider.BC.name());
		if (pemKeyObject instanceof PEMKeyPair pemKeyPair)
		{
			return converter.getKeyPair(pemKeyPair).getPrivate();
		}
		if (pemKeyObject instanceof PrivateKeyInfo privateKeyInfo)
		{
			return converter.getPrivateKey(privateKeyInfo);
		}
		throw new InvalidKeySpecException(
			source + " holds no private key that can be read without a password, but "
				+ (pemKeyObject == null
					? "nothing that the pem parser recognises"
					: "a " + pemKeyObject.getClass().getSimpleName()));
	}

	/**
	 * Reads the given {@link File}( in *.pem format) that contains a public key, of whatever
	 * algorithm it was made with
	 * <p>
	 * A SubjectPublicKeyInfo names its algorithm in its algorithm identifier, so the algorithm is
	 * read from the file rather than assumed. It used to be taken as RSA, which made every ec, dsa,
	 * edwards, montgomery or diffie-hellman public key unreadable although this library had just
	 * written it (issue #23).
	 *
	 * @param keyPemFile
	 *            the file with the public key ( in *.pem format)
	 * @return the {@link PublicKey} object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws InvalidKeySpecException
	 *             is thrown if the given file holds no public key
	 */
	public static PublicKey readPemPublicKey(final @NonNull File keyPemFile)
		throws IOException, InvalidKeySpecException
	{
		return toPublicKey(readPemKeyObject(keyPemFile),
			"The file '" + keyPemFile.getAbsolutePath() + "'");
	}

	/**
	 * Builds the {@link PublicKey} object from what the pem parser made of a document
	 *
	 * @param pemKeyObject
	 *            what the pem parser returned, may be null
	 * @param source
	 *            what to call the document in the failure message
	 * @return the {@link PublicKey} object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws InvalidKeySpecException
	 *             is thrown if the given object is no public key
	 */
	private static PublicKey toPublicKey(final Object pemKeyObject, final String source)
		throws IOException, InvalidKeySpecException
	{
		JcaPEMKeyConverter converter = new JcaPEMKeyConverter()
			.setProvider(SecurityProvider.BC.name());
		if (pemKeyObject instanceof SubjectPublicKeyInfo publicKeyInfo)
		{
			return converter.getPublicKey(publicKeyInfo);
		}
		// a traditional private key file carries the public values too, so the public half could be
		// taken out of it. It is not: a caller that asks for a public key and hands over a private
		// key file has made a mistake worth hearing about, not one worth papering over
		throw new InvalidKeySpecException(source + " holds no public key, but "
			+ (pemKeyObject == null
				? "nothing that the pem parser recognises"
				: "a " + pemKeyObject.getClass().getSimpleName()));
	}

	/**
	 * Reads the given {@link File}( in *.pem format) that contains private key
	 *
	 * @param keyPemFile
	 *            the file with the private key ( in *.pem format)
	 * @param algorithm
	 *            the algorithm for the {@link KeyFactory}
	 * @return the {@link PrivateKey} object or null if the given file is not private key
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails
	 * @throws NoSuchProviderException
	 *             is thrown if the specified provider is not registered in the security provider
	 *             list
	 */
	public static PrivateKey readPrivateKey(final @NonNull File keyPemFile,
		final @NonNull Algorithm algorithm) throws IOException, NoSuchAlgorithmException,
		InvalidKeySpecException, NoSuchProviderException
	{
		return PrivateKeyReader.readPrivateKey(getPemObject(keyPemFile).getContent(),
			algorithm.getAlgorithm());
	}

	/**
	 * Transform the given {@link PemObject} object in pem format {@link String} object
	 *
	 * @param pemObject
	 *            the pem object
	 * @return the string
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 */
	public static String toPemFormat(final @NonNull PemObject pemObject) throws IOException
	{
		final StringWriter stringWriter = new StringWriter();
		final PemWriter pemWriter = new PemWriter(stringWriter);
		pemWriter.writeObject(pemObject);
		pemWriter.close();
		return stringWriter.toString();
	}

	/**
	 * Transform the given key {@link File} object in pem format {@link String} object
	 *
	 * @param file
	 *            the key file
	 * @return the string or null if the given key file is not in pem format
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 */
	public static Optional<String> toPemFormat(final @NonNull File file) throws IOException
	{
		PemObject pemObject = getPemObject(file);
		if (pemObject != null)
		{
			return Optional.of(toPemFormat(pemObject));
		}
		return Optional.empty();
	}

	/**
	 * Transform the given {@link PemObject} object in to a byte array in the der format
	 *
	 * @param pemObject
	 *            the pem object
	 * @return the byte array in the der format
	 */
	public static byte[] toDer(final @NonNull PemObject pemObject)
	{
		return pemObject.getContent();
	}

	/**
	 * Get the {@link PemType} the given {@link PemObject} object
	 *
	 * @param pemObject
	 *            the pem object
	 * @return the {@link PemType} the given {@link PemObject} object
	 */
	public static PemType getPemType(final @NonNull PemObject pemObject)
	{
		return PemType.toPemType(pemObject.getType());
	}

	/**
	 * Get the {@link PemType} the given {@link File} object
	 *
	 * @param file
	 *            the file
	 * @return the {@link PemType} the given {@link File} object
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 */
	public static PemType getPemType(final @NonNull File file) throws IOException
	{
		PemObject pemObject = getPemObject(file);
		if (pemObject == null)
		{
			throw new RuntimeException("Given file contains no pem formatted key");
		}
		return getPemType(pemObject);
	}
}
