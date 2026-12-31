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
package io.github.astrapi69.crypt.data.model;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.util.Arrays;
import java.util.Objects;

import io.github.astrapi69.crypt.data.factory.KeyStoreFactory;
import io.github.astrapi69.file.create.model.FileInfo;

/**
 * Data class representing key store information.
 */
public class KeyStoreInfo
{
	/**
	 * The file information of the key store.
	 */
	private final FileInfo fileInfo;

	/**
	 * The type of the key store.
	 */
	private final String type;

	/**
	 * The password for the key store.
	 */
	private final char[] keystorePassword;

	/**
	 * Factory method to create a new empty {@link KeyStore} object from the given
	 * {@link KeyStoreInfo} object.
	 *
	 * @param keyStoreInfo
	 *            the {@link KeyStoreInfo} object containing the key store details.
	 * @return the newly created {@link KeyStore} object.
	 * @throws KeyStoreException
	 *             if there is an error accessing the key store.
	 * @throws NoSuchAlgorithmException
	 *             if instantiation of the SecretKeyFactory object fails.
	 * @throws CertificateException
	 *             if there is an error with a certificate.
	 * @throws FileNotFoundException
	 *             if the key store file is not found.
	 * @throws IOException
	 *             if an I/O exception occurs.
	 */
	public static KeyStore toKeyStore(KeyStoreInfo keyStoreInfo)
		throws CertificateException, KeyStoreException, NoSuchAlgorithmException, IOException
	{
		return KeyStoreFactory.newKeyStore(keyStoreInfo);
	}

	/**
	 * The builder of {@link KeyStoreInfo}, which a subclass extends through its type parameters
	 *
	 * @param <C>
	 *            the type of the {@link KeyStoreInfo} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class KeyStoreInfoBuilder<C extends KeyStoreInfo, B extends KeyStoreInfo.KeyStoreInfoBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link KeyStoreInfo#builder()} returns one, and a subclass of
		 * {@link KeyStoreInfo} builds its own through it
		 */
		public KeyStoreInfoBuilder()
		{
		}

		private FileInfo fileInfo;

		private String type;

		private char[] keystorePassword;

		/**
		 * Takes every value of the given instance into this builder
		 *
		 * @param instance
		 *            the instance whose values this builder takes
		 * @return this builder
		 */
		protected B $fillValuesFrom(final C instance)
		{
			KeyStoreInfo.KeyStoreInfoBuilder.$fillValuesFromInstanceIntoBuilder(instance, this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final KeyStoreInfo instance,
			final KeyStoreInfo.KeyStoreInfoBuilder<?, ?> b)
		{
			b.fileInfo(instance.fileInfo);
			b.type(instance.type);
			b.keystorePassword(instance.keystorePassword);
		}

		/**
		 * Sets the file information of the key store of the {@link KeyStoreInfo} this builder
		 * builds
		 *
		 * @param fileInfo
		 *            the file information of the key store
		 * @return this builder
		 */
		public B fileInfo(final FileInfo fileInfo)
		{
			Objects.requireNonNull(fileInfo, "fileInfo is marked non-null but is null");
			this.fileInfo = fileInfo;
			return self();
		}

		/**
		 * Sets the type of the key store of the {@link KeyStoreInfo} this builder builds
		 *
		 * @param type
		 *            the type of the key store
		 * @return this builder
		 */
		public B type(final String type)
		{
			Objects.requireNonNull(type, "type is marked non-null but is null");
			this.type = type;
			return self();
		}

		/**
		 * Sets the password for the key store of the {@link KeyStoreInfo} this builder builds
		 *
		 * @param keystorePassword
		 *            the password for the key store
		 * @return this builder
		 */
		public B keystorePassword(final char[] keystorePassword)
		{
			Objects.requireNonNull(keystorePassword,
				"keystorePassword is marked non-null but is null");
			this.keystorePassword = keystorePassword;
			return self();
		}

		/**
		 * Returns this builder as the type its setting methods return
		 *
		 * @return this builder
		 */
		protected abstract B self();

		/**
		 * Builds a new {@link KeyStoreInfo} from the values of this builder
		 *
		 * @return the new {@link KeyStoreInfo}
		 */
		public abstract C build();

		/**
		 * Returns the file and the type of the key store as text; the password is left out, since
		 * such a text ends up in log files and error messages
		 *
		 * @return the text without the password
		 */
		@Override
		public String toString()
		{
			return "KeyStoreInfo.KeyStoreInfoBuilder(fileInfo=" + this.fileInfo + ", type="
				+ this.type + ")";
		}
	}

	private static final class KeyStoreInfoBuilderImpl
		extends
			KeyStoreInfo.KeyStoreInfoBuilder<KeyStoreInfo, KeyStoreInfo.KeyStoreInfoBuilderImpl>
	{
		private KeyStoreInfoBuilderImpl()
		{
		}

		@Override
		protected KeyStoreInfo.KeyStoreInfoBuilderImpl self()
		{
			return this;
		}

		@Override
		public KeyStoreInfo build()
		{
			return new KeyStoreInfo(this);
		}
	}

	/**
	 * Creates a new {@link KeyStoreInfo} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected KeyStoreInfo(final KeyStoreInfo.KeyStoreInfoBuilder<?, ?> b)
	{
		this.fileInfo = b.fileInfo;
		Objects.requireNonNull(fileInfo, "fileInfo is marked non-null but is null");
		this.type = b.type;
		Objects.requireNonNull(type, "type is marked non-null but is null");
		this.keystorePassword = b.keystorePassword;
		Objects.requireNonNull(keystorePassword, "keystorePassword is marked non-null but is null");
	}

	/**
	 * Creates a new, empty builder of {@link KeyStoreInfo}
	 *
	 * @return the new builder
	 */
	public static KeyStoreInfo.KeyStoreInfoBuilder<?, ?> builder()
	{
		return new KeyStoreInfo.KeyStoreInfoBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link KeyStoreInfo}
	 *
	 * @return the new builder
	 */
	public KeyStoreInfo.KeyStoreInfoBuilder<?, ?> toBuilder()
	{
		return new KeyStoreInfo.KeyStoreInfoBuilderImpl().$fillValuesFrom(this);
	}

	/**
	 * Returns the file information of the key store
	 *
	 * @return the file information of the key store
	 */
	public FileInfo getFileInfo()
	{
		return this.fileInfo;
	}

	/**
	 * Returns the type of the key store
	 *
	 * @return the type of the key store
	 */
	public String getType()
	{
		return this.type;
	}

	/**
	 * Returns the password for the key store
	 *
	 * @return the password for the key store
	 */
	public char[] getKeystorePassword()
	{
		return this.keystorePassword;
	}

	@Override
	public boolean equals(final Object o)
	{
		if (o == this)
		{
			return true;
		}
		if (!(o instanceof KeyStoreInfo other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getFileInfo(), other.getFileInfo())
			&& Objects.equals(getType(), other.getType())
			&& Arrays.equals(getKeystorePassword(), other.getKeystorePassword());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getFileInfo(), getType(), Arrays.hashCode(getKeystorePassword()));
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link KeyStoreInfo}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link KeyStoreInfo}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof KeyStoreInfo;
	}

	/**
	 * Returns the file and the type of the key store as text; the password is left out, since such
	 * a text ends up in log files and error messages
	 *
	 * @return the text without the password
	 */
	@Override
	public String toString()
	{
		return "KeyStoreInfo(fileInfo=" + this.getFileInfo() + ", type=" + this.getType() + ")";
	}
}
