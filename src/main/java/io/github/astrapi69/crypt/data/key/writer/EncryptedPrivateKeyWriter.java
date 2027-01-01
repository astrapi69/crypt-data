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
package io.github.astrapi69.crypt.data.key.writer;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.InvalidParameterSpecException;
import java.util.Objects;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEParameterSpec;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

import io.github.astrapi69.crypt.data.factory.KeySpecFactory;
import io.github.astrapi69.crypt.data.key.reader.EncryptedPrivateKeyReader;
import io.github.astrapi69.crypt.data.secret.PasswordBasedKey;

/**
 * The class {@link EncryptedPrivateKeyWriter} is a utility class for write and protect
 * {@link PrivateKey} objects with a password to files. What it writes is a PKCS#8 structure
 * protected with PBES2: PBKDF2 with HMAC-SHA256 and 600000 rounds derives the key from the
 * password, AES-256 encrypts with it. {@link EncryptedPrivateKeyReader} opens it, and what the
 * versions up to 13.4 wrote as well
 *
 * @author Asterios Raptis
 */
public final class EncryptedPrivateKeyWriter
{

	/** PBES2: PBKDF2 with HMAC-SHA256 derives the key, AES-256 in CBC mode encrypts with it */
	private static final String ENCRYPTION_SCHEME = "PBEWithHmacSHA256AndAES_256";

	/** What a guess at the password costs somebody who has the file */
	private static final int ITERATION_COUNT = 600_000;

	private static final int SALT_LENGTH = 16;

	private static final int AES_BLOCK_LENGTH = 16;

	private EncryptedPrivateKeyWriter()
	{
	}

	/**
	 * Encrypt the given {@link PrivateKey} with the given password and write the result to the
	 * given {@link File}.
	 *
	 * @param privateKey
	 *            the private key to encrypt
	 * @param file
	 *            the file
	 * @param password
	 *            the password
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cypher object fails.
	 * @throws IllegalBlockSizeException
	 *             the illegal block size exception
	 * @throws BadPaddingException
	 *             is thrown when a particular padding mechanism is expected for the input data but
	 *             the data is not padded properly.
	 * @throws InvalidParameterSpecException
	 *             the invalid parameter spec exception
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 * @deprecated a {@link String} cannot be overwritten once it is not needed any more; use
	 *             {@link #encryptPrivateKeyWithPassword(PrivateKey, File, char[])}, which takes the
	 *             password as characters
	 */
	@Deprecated(since = "13.5")
	public static void encryptPrivateKeyWithPassword(final PrivateKey privateKey, final File file,
		final String password) throws NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidKeyException, InvalidAlgorithmParameterException,
		IllegalBlockSizeException, BadPaddingException, InvalidParameterSpecException, IOException
	{
		encryptPrivateKeyWithPassword(privateKey, file, password.toCharArray());
	}

	/**
	 * Encrypt the given {@link PrivateKey} with the given password and write the result to the
	 * given {@link File}.
	 *
	 * @param privateKey
	 *            the private key to encrypt
	 * @param file
	 *            the file
	 * @param password
	 *            the password, which is left as it is given
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cypher object fails.
	 * @throws IllegalBlockSizeException
	 *             the illegal block size exception
	 * @throws BadPaddingException
	 *             is thrown when a particular padding mechanism is expected for the input data but
	 *             the data is not padded properly.
	 * @throws InvalidParameterSpecException
	 *             the invalid parameter spec exception
	 * @throws IOException
	 *             Signals that an I/O exception has occurred
	 */
	public static void encryptPrivateKeyWithPassword(final PrivateKey privateKey, final File file,
		final char[] password) throws NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidKeyException, InvalidAlgorithmParameterException,
		IllegalBlockSizeException, BadPaddingException, InvalidParameterSpecException, IOException
	{
		Objects.requireNonNull(password, "a password is required");
		ByteArrayOutputStream encrypted = new ByteArrayOutputStream();
		encryptPrivateKeyWithPassword(privateKey, encrypted, password);
		KeyWriter.writeWhole(encrypted, file);
	}

	/**
	 * Encrypt the given {@link PrivateKey} with the given password and write the result to the
	 * given {@link OutputStream}.
	 *
	 * @param privateKey
	 *            the private key to encrypt
	 * @param outputStream
	 *            the output stream
	 * @param password
	 *            the password
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cypher object fails.
	 * @throws IllegalBlockSizeException
	 *             the illegal block size exception
	 * @throws BadPaddingException
	 *             is thrown when a particular padding mechanism is expected for the input data but
	 *             the data is not padded properly.
	 * @throws InvalidParameterSpecException
	 *             the invalid parameter spec exception
	 * @throws IOException
	 *             Signals that an I/O exception has occurred.
	 * @deprecated a {@link String} cannot be overwritten once it is not needed any more; use
	 *             {@link #encryptPrivateKeyWithPassword(PrivateKey, OutputStream, char[])}, which
	 *             takes the password as characters
	 */
	@Deprecated(since = "13.5")
	public static void encryptPrivateKeyWithPassword(final PrivateKey privateKey,
		final OutputStream outputStream, final String password)
		throws NoSuchAlgorithmException, InvalidKeySpecException, NoSuchPaddingException,
		InvalidKeyException, InvalidAlgorithmParameterException, IllegalBlockSizeException,
		BadPaddingException, InvalidParameterSpecException, IOException
	{
		encryptPrivateKeyWithPassword(privateKey, outputStream,
			password == null ? null : password.toCharArray());
	}

	/**
	 * Encrypt the given {@link PrivateKey} with the given password and write the result to the
	 * given {@link OutputStream}.
	 *
	 * @param privateKey
	 *            the private key to encrypt
	 * @param outputStream
	 *            the output stream
	 * @param password
	 *            the password, which is left as it is given
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cypher object fails.
	 * @throws IllegalBlockSizeException
	 *             the illegal block size exception
	 * @throws BadPaddingException
	 *             is thrown when a particular padding mechanism is expected for the input data but
	 *             the data is not padded properly.
	 * @throws InvalidParameterSpecException
	 *             the invalid parameter spec exception
	 * @throws IOException
	 *             Signals that an I/O exception has occurred.
	 */
	public static void encryptPrivateKeyWithPassword(final PrivateKey privateKey,
		final OutputStream outputStream, final char[] password)
		throws NoSuchAlgorithmException, InvalidKeySpecException, NoSuchPaddingException,
		InvalidKeyException, InvalidAlgorithmParameterException, IllegalBlockSizeException,
		BadPaddingException, InvalidParameterSpecException, IOException
	{
		Objects.requireNonNull(outputStream);
		// closed also when the encryption or the write fails, where it used to stay open (#130)
		try (outputStream)
		{
			final byte[] encryptedPrivateKeyWithPasswordBytes = encryptPrivateKeyWithPassword(
				privateKey, password);
			outputStream.write(encryptedPrivateKeyWithPasswordBytes);
		}
	}

	/**
	 * Encrypt the given {@link PrivateKey} with the given password and return the resulted byte
	 * array.
	 *
	 * @param privateKey
	 *            the private key to encrypt
	 * @param password
	 *            the password
	 * @return the byte[]
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cypher object fails.
	 * @throws IllegalBlockSizeException
	 *             the illegal block size exception
	 * @throws BadPaddingException
	 *             is thrown when a particular padding mechanism is expected for the input data but
	 *             the data is not padded properly.
	 * @throws InvalidParameterSpecException
	 *             the invalid parameter spec exception
	 * @throws IOException
	 *             Signals that an I/O exception has occurred.
	 * @deprecated a {@link String} cannot be overwritten once it is not needed any more; use
	 *             {@link #encryptPrivateKeyWithPassword(PrivateKey, char[])}, which takes the
	 *             password as characters
	 */
	@Deprecated(since = "13.5")
	public static byte[] encryptPrivateKeyWithPassword(final PrivateKey privateKey,
		final String password) throws NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidKeyException, InvalidAlgorithmParameterException,
		IllegalBlockSizeException, BadPaddingException, InvalidParameterSpecException, IOException
	{
		return encryptPrivateKeyWithPassword(privateKey, password.toCharArray());
	}

	/**
	 * Encrypt the given {@link PrivateKey} with the given password and return the resulted byte
	 * array.
	 *
	 * @param privateKey
	 *            the private key to encrypt
	 * @param password
	 *            the password, which is left as it is given
	 * @return the byte[]
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cypher object fails.
	 * @throws IllegalBlockSizeException
	 *             the illegal block size exception
	 * @throws BadPaddingException
	 *             is thrown when a particular padding mechanism is expected for the input data but
	 *             the data is not padded properly.
	 * @throws InvalidParameterSpecException
	 *             the invalid parameter spec exception
	 * @throws IOException
	 *             Signals that an I/O exception has occurred.
	 */
	public static byte[] encryptPrivateKeyWithPassword(final PrivateKey privateKey,
		final char[] password) throws NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidKeyException, InvalidAlgorithmParameterException,
		IllegalBlockSizeException, BadPaddingException, InvalidParameterSpecException, IOException
	{
		Objects.requireNonNull(password, "a password is required");
		final Cipher cipher = Cipher.getInstance(ENCRYPTION_SCHEME);
		final byte[] ciphertext;
		try (PasswordBasedKey passwordBasedKey = PasswordBasedKey
			.of(KeySpecFactory.newPBEKeySpec(password), ENCRYPTION_SCHEME))
		{
			cipher.init(Cipher.ENCRYPT_MODE, passwordBasedKey.secretKey(),
				new PBEParameterSpec(randomBytes(SALT_LENGTH), ITERATION_COUNT,
					new IvParameterSpec(randomBytes(AES_BLOCK_LENGTH))));
			ciphertext = cipher.doFinal(privateKey.getEncoded());
		}

		// the JDK writes the parameters, but not the structure around them: its own class for that
		// does not know the scheme by its name
		return new org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo(
			new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2,
				PBES2Parameters.getInstance(cipher.getParameters().getEncoded())),
			ciphertext).getEncoded(ASN1Encoding.DER);
	}

	private static byte[] randomBytes(final int length)
	{
		final byte[] bytes = new byte[length];
		new SecureRandom().nextBytes(bytes);
		return bytes;
	}

	/**
	 * Gets the private key from the given encrypted byte array with the given password. This method
	 * is the counterpart of the method
	 * {@link EncryptedPrivateKeyWriter#encryptPrivateKeyWithPassword(PrivateKey, String)}
	 *
	 * @param derEncodedPkcs8byteArray
	 *            the DER encoded PKCS#8 encrypted key as byte array
	 * @param password
	 *            the password
	 * @return the private key from the given encrypted byte array with the given password
	 * @throws IOException
	 *             Signals that an I/O exception has occurred.
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the cypher object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 * @deprecated a {@link String} cannot be overwritten once it is not needed any more; use
	 *             {@link #getPasswordProtectedPrivateKey(byte[], char[])}, which takes the password
	 *             as characters
	 */
	@Deprecated(since = "13.5")
	public static PrivateKey getPasswordProtectedPrivateKey(byte[] derEncodedPkcs8byteArray,
		String password) throws IOException, NoSuchPaddingException, NoSuchAlgorithmException,
		InvalidKeySpecException, InvalidAlgorithmParameterException, InvalidKeyException
	{
		return getPasswordProtectedPrivateKey(derEncodedPkcs8byteArray, password.toCharArray());
	}

	/**
	 * Gets the private key from the given encrypted byte array with the given password. This method
	 * is the counterpart of the method
	 * {@link EncryptedPrivateKeyWriter#encryptPrivateKeyWithPassword(PrivateKey, char[])}
	 *
	 * @param derEncodedPkcs8byteArray
	 *            the DER encoded PKCS#8 encrypted key as byte array
	 * @param password
	 *            the password, which is left as it is given
	 * @return the private key from the given encrypted byte array with the given password
	 * @throws IOException
	 *             Signals that an I/O exception has occurred.
	 * @throws NoSuchPaddingException
	 *             is thrown if instantiation of the cypher object fails
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the cypher object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails
	 */
	public static PrivateKey getPasswordProtectedPrivateKey(byte[] derEncodedPkcs8byteArray,
		final char[] password) throws IOException, NoSuchPaddingException, NoSuchAlgorithmException,
		InvalidKeySpecException, InvalidAlgorithmParameterException, InvalidKeyException
	{
		Objects.requireNonNull(password, "a password is required");
		return EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(derEncodedPkcs8byteArray,
			password);
	}

}
