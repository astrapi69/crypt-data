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

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.security.auth.DestroyFailedException;

/**
 * The key a password based cipher is initialised with, for as long as that takes. The specification
 * it is derived from holds a copy of the password, and so does the key the JDK makes; the first is
 * overwritten once the key is there or could not be made, the second when this is closed:
 *
 * <pre>
 * try (PasswordBasedKey passwordBasedKey = PasswordBasedKey.of(keySpec, algorithm))
 * {
 * 	cipher.init(Cipher.DECRYPT_MODE, passwordBasedKey.secretKey(), parameters);
 * }
 * </pre>
 *
 * A cipher keeps what it needs of the key when it is initialised, so it works on afterwards
 */
public final class PasswordBasedKey implements AutoCloseable
{

	private final SecretKey secretKey;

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
	 * @return the key, to be closed when the cipher is initialised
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
	 * Destroys the key. A provider whose keys cannot be destroyed leaves it to the garbage
	 * collector, as every key was left before
	 */
	@Override
	public void close()
	{
		try
		{
			secretKey.destroy();
		}
		catch (DestroyFailedException notSupportedByTheProvider)
		{
			// the cipher is initialised and works, there is nothing to undo and nobody to tell
		}
	}
}
