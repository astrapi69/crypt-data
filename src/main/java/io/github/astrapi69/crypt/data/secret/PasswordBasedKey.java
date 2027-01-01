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
package io.github.astrapi69.crypt.data.secret;

import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.security.auth.DestroyFailedException;

/**
 * The key a password based cipher is initialised with, for as long as the cipher needs it. The
 * specification it is derived from holds a copy of the password, and so does the key the JDK makes;
 * the first is overwritten once the key is there or could not be made, the second when this is
 * closed, which is when the cipher has done its work:
 *
 * <pre>
 * try (PasswordBasedKey passwordBasedKey = PasswordBasedKey.of(keySpec, algorithm))
 * {
 * 	cipher.init(Cipher.DECRYPT_MODE, passwordBasedKey.secretKey(), parameters);
 * 	return cipher.doFinal(encrypted);
 * }
 * </pre>
 *
 * A cipher that is handed to the caller works on afterwards, and its key is left to it with
 * {@link #leaveTo(Cipher)}
 */
public final class PasswordBasedKey implements AutoCloseable
{

	/** The provider whose ciphers copy what they need of a key when they are initialised */
	private static final String JDK_PROVIDER = "SunJCE";

	private final SecretKey secretKey;

	private boolean leftToTheCipher;

	private PasswordBasedKey(final SecretKey secretKey)
	{
		this.secretKey = secretKey;
	}

	/**
	 * Derives the key from the given specification of a password, whose copy of the password is
	 * overwritten
	 *
	 * @param passwordKeySpec
	 *            the specification of the password, a {@link PBEKeySpec}
	 * @param algorithm
	 *            the algorithm
	 * @return the key, to be closed when the cipher has done its work
	 * @throws NoSuchAlgorithmException
	 *             if no provider has the algorithm
	 * @throws InvalidKeySpecException
	 *             if no key can be made from the specification
	 */
	public static PasswordBasedKey of(final KeySpec passwordKeySpec, final String algorithm)
		throws NoSuchAlgorithmException, InvalidKeySpecException
	{
		return new PasswordBasedKey(derive((PBEKeySpec)passwordKeySpec, algorithm));
	}

	/**
	 * Derives a key the caller keeps, and overwrites the copy of the password in the given
	 * specification, also when no key can be made
	 *
	 * @param passwordKeySpec
	 *            the specification of the password
	 * @param algorithm
	 *            the algorithm
	 * @return the key
	 * @throws NoSuchAlgorithmException
	 *             if no provider has the algorithm
	 * @throws InvalidKeySpecException
	 *             if no key can be made from the specification
	 */
	public static SecretKey derive(final PBEKeySpec passwordKeySpec, final String algorithm)
		throws NoSuchAlgorithmException, InvalidKeySpecException
	{
		try
		{
			return SecretKeyFactory.getInstance(algorithm).generateSecret(passwordKeySpec);
		}
		finally
		{
			passwordKeySpec.clearPassword();
		}
	}

	/**
	 * Gets the key to initialise a cipher with
	 *
	 * @return the key
	 */
	public SecretKey secretKey()
	{
		return secretKey;
	}

	/**
	 * Leaves the key to the given cipher, which the caller goes on using. A cipher of the JDK has
	 * copied what it needs, so its key is destroyed as any other when this is closed. A cipher of
	 * another provider may read the key itself again: those of Bouncy Castle for RC4 and Twofish do
	 * so after every message, and would encrypt the next one with the zeros a destroyed key holds.
	 * Such a key is left to the garbage collector, together with its cipher
	 *
	 * @param cipher
	 *            the cipher, initialised with this key
	 */
	public void leaveTo(final Cipher cipher)
	{
		leftToTheCipher = !JDK_PROVIDER.equals(cipher.getProvider().getName());
	}

	/**
	 * Destroys the key, unless it was left to a cipher that may still read it. A provider whose
	 * keys cannot be destroyed leaves it to the garbage collector, as every key was left before
	 */
	@Override
	public void close()
	{
		if (leftToTheCipher)
		{
			return;
		}
		try
		{
			secretKey.destroy();
		}
		catch (DestroyFailedException notSupportedByTheProvider)
		{
			// the cipher has done its work, there is nothing to undo and nobody to tell
		}
	}
}
