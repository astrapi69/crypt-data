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

import java.util.Arrays;
import java.util.Objects;

/**
 * Data class representing shared secret information used in cryptographic operations.
 */
public class SharedSecretInfo
{
	/**
	 * Information about the private key.
	 */
	private KeyInfo privateKeyInfo;

	/**
	 * Information about the public key.
	 */
	private KeyInfo publicKeyInfo;

	/**
	 * The algorithm used for key agreement.
	 */
	private String keyAgreementAlgorithm;

	/**
	 * The algorithm used for the secret key.
	 */
	private String secretKeyAlgorithm;

	/**
	 * The provider for the cryptographic algorithms.
	 */
	private String provider;

	/**
	 * The algorithm used for encryption and decryption.
	 */
	private String cipherAlgorithm;

	/**
	 * The initialization vector for the cipher algorithm.
	 */
	private byte[] iv;

	/**
	 * The builder of {@link SharedSecretInfo}, which a subclass extends through its type parameters
	 *
	 * @param <C>
	 *            the type of the {@link SharedSecretInfo} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class SharedSecretInfoBuilder<C extends SharedSecretInfo, B extends SharedSecretInfo.SharedSecretInfoBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link SharedSecretInfo#builder()} returns one, and a subclass of
		 * {@link SharedSecretInfo} builds its own through it
		 */
		public SharedSecretInfoBuilder()
		{
		}

		private KeyInfo privateKeyInfo;

		private KeyInfo publicKeyInfo;

		private String keyAgreementAlgorithm;

		private String secretKeyAlgorithm;

		private String provider;

		private String cipherAlgorithm;

		private byte[] iv;

		/**
		 * Takes every value of the given instance into this builder
		 *
		 * @param instance
		 *            the instance whose values this builder takes
		 * @return this builder
		 */
		protected B $fillValuesFrom(final C instance)
		{
			SharedSecretInfo.SharedSecretInfoBuilder.$fillValuesFromInstanceIntoBuilder(instance,
				this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final SharedSecretInfo instance,
			final SharedSecretInfo.SharedSecretInfoBuilder<?, ?> b)
		{
			b.privateKeyInfo(instance.privateKeyInfo);
			b.publicKeyInfo(instance.publicKeyInfo);
			b.keyAgreementAlgorithm(instance.keyAgreementAlgorithm);
			b.secretKeyAlgorithm(instance.secretKeyAlgorithm);
			b.provider(instance.provider);
			b.cipherAlgorithm(instance.cipherAlgorithm);
			b.iv(instance.iv);
		}

		/**
		 * Sets information about the private key of the {@link SharedSecretInfo} this builder
		 * builds
		 *
		 * @param privateKeyInfo
		 *            information about the private key
		 * @return this builder
		 */
		public B privateKeyInfo(final KeyInfo privateKeyInfo)
		{
			this.privateKeyInfo = privateKeyInfo;
			return self();
		}

		/**
		 * Sets information about the public key of the {@link SharedSecretInfo} this builder builds
		 *
		 * @param publicKeyInfo
		 *            information about the public key
		 * @return this builder
		 */
		public B publicKeyInfo(final KeyInfo publicKeyInfo)
		{
			this.publicKeyInfo = publicKeyInfo;
			return self();
		}

		/**
		 * Sets the algorithm used for key agreement of the {@link SharedSecretInfo} this builder
		 * builds
		 *
		 * @param keyAgreementAlgorithm
		 *            the algorithm used for key agreement
		 * @return this builder
		 */
		public B keyAgreementAlgorithm(final String keyAgreementAlgorithm)
		{
			this.keyAgreementAlgorithm = keyAgreementAlgorithm;
			return self();
		}

		/**
		 * Sets the algorithm used for the secret key of the {@link SharedSecretInfo} this builder
		 * builds
		 *
		 * @param secretKeyAlgorithm
		 *            the algorithm used for the secret key
		 * @return this builder
		 */
		public B secretKeyAlgorithm(final String secretKeyAlgorithm)
		{
			this.secretKeyAlgorithm = secretKeyAlgorithm;
			return self();
		}

		/**
		 * Sets the provider for the cryptographic algorithms of the {@link SharedSecretInfo} this
		 * builder builds
		 *
		 * @param provider
		 *            the provider for the cryptographic algorithms
		 * @return this builder
		 */
		public B provider(final String provider)
		{
			this.provider = provider;
			return self();
		}

		/**
		 * Sets the algorithm used for encryption and decryption of the {@link SharedSecretInfo}
		 * this builder builds
		 *
		 * @param cipherAlgorithm
		 *            the algorithm used for encryption and decryption
		 * @return this builder
		 */
		public B cipherAlgorithm(final String cipherAlgorithm)
		{
			this.cipherAlgorithm = cipherAlgorithm;
			return self();
		}

		/**
		 * Sets the initialization vector for the cipher algorithm of the {@link SharedSecretInfo}
		 * this builder builds
		 *
		 * @param iv
		 *            the initialization vector for the cipher algorithm
		 * @return this builder
		 */
		public B iv(final byte[] iv)
		{
			this.iv = iv;
			return self();
		}

		/**
		 * Returns this builder as the type its setting methods return
		 *
		 * @return this builder
		 */
		protected abstract B self();

		/**
		 * Builds a new {@link SharedSecretInfo} from the values of this builder
		 *
		 * @return the new {@link SharedSecretInfo}
		 */
		public abstract C build();

		@Override
		public String toString()
		{
			return "SharedSecretInfo.SharedSecretInfoBuilder(privateKeyInfo=" + this.privateKeyInfo
				+ ", publicKeyInfo=" + this.publicKeyInfo + ", keyAgreementAlgorithm="
				+ this.keyAgreementAlgorithm + ", secretKeyAlgorithm=" + this.secretKeyAlgorithm
				+ ", provider=" + this.provider + ", cipherAlgorithm=" + this.cipherAlgorithm
				+ ", iv=" + Arrays.toString(this.iv) + ")";
		}
	}

	private static final class SharedSecretInfoBuilderImpl
		extends
			SharedSecretInfo.SharedSecretInfoBuilder<SharedSecretInfo, SharedSecretInfo.SharedSecretInfoBuilderImpl>
	{
		private SharedSecretInfoBuilderImpl()
		{
		}

		@Override
		protected SharedSecretInfo.SharedSecretInfoBuilderImpl self()
		{
			return this;
		}

		@Override
		public SharedSecretInfo build()
		{
			return new SharedSecretInfo(this);
		}
	}

	/**
	 * Creates a new {@link SharedSecretInfo} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected SharedSecretInfo(final SharedSecretInfo.SharedSecretInfoBuilder<?, ?> b)
	{
		this.privateKeyInfo = b.privateKeyInfo;
		this.publicKeyInfo = b.publicKeyInfo;
		this.keyAgreementAlgorithm = b.keyAgreementAlgorithm;
		this.secretKeyAlgorithm = b.secretKeyAlgorithm;
		this.provider = b.provider;
		this.cipherAlgorithm = b.cipherAlgorithm;
		this.iv = b.iv;
	}

	/**
	 * Creates a new, empty builder of {@link SharedSecretInfo}
	 *
	 * @return the new builder
	 */
	public static SharedSecretInfo.SharedSecretInfoBuilder<?, ?> builder()
	{
		return new SharedSecretInfo.SharedSecretInfoBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link SharedSecretInfo}
	 *
	 * @return the new builder
	 */
	public SharedSecretInfo.SharedSecretInfoBuilder<?, ?> toBuilder()
	{
		return new SharedSecretInfo.SharedSecretInfoBuilderImpl().$fillValuesFrom(this);
	}

	/**
	 * Returns information about the private key
	 *
	 * @return information about the private key
	 */
	public KeyInfo getPrivateKeyInfo()
	{
		return this.privateKeyInfo;
	}

	/**
	 * Returns information about the public key
	 *
	 * @return information about the public key
	 */
	public KeyInfo getPublicKeyInfo()
	{
		return this.publicKeyInfo;
	}

	/**
	 * Returns the algorithm used for key agreement
	 *
	 * @return the algorithm used for key agreement
	 */
	public String getKeyAgreementAlgorithm()
	{
		return this.keyAgreementAlgorithm;
	}

	/**
	 * Returns the algorithm used for the secret key
	 *
	 * @return the algorithm used for the secret key
	 */
	public String getSecretKeyAlgorithm()
	{
		return this.secretKeyAlgorithm;
	}

	/**
	 * Returns the provider for the cryptographic algorithms
	 *
	 * @return the provider for the cryptographic algorithms
	 */
	public String getProvider()
	{
		return this.provider;
	}

	/**
	 * Returns the algorithm used for encryption and decryption
	 *
	 * @return the algorithm used for encryption and decryption
	 */
	public String getCipherAlgorithm()
	{
		return this.cipherAlgorithm;
	}

	/**
	 * Returns the initialization vector for the cipher algorithm
	 *
	 * @return the initialization vector for the cipher algorithm
	 */
	public byte[] getIv()
	{
		return this.iv;
	}

	/**
	 * Sets information about the private key
	 *
	 * @param privateKeyInfo
	 *            information about the private key
	 */
	public void setPrivateKeyInfo(final KeyInfo privateKeyInfo)
	{
		this.privateKeyInfo = privateKeyInfo;
	}

	/**
	 * Sets information about the public key
	 *
	 * @param publicKeyInfo
	 *            information about the public key
	 */
	public void setPublicKeyInfo(final KeyInfo publicKeyInfo)
	{
		this.publicKeyInfo = publicKeyInfo;
	}

	/**
	 * Sets the algorithm used for key agreement
	 *
	 * @param keyAgreementAlgorithm
	 *            the algorithm used for key agreement
	 */
	public void setKeyAgreementAlgorithm(final String keyAgreementAlgorithm)
	{
		this.keyAgreementAlgorithm = keyAgreementAlgorithm;
	}

	/**
	 * Sets the algorithm used for the secret key
	 *
	 * @param secretKeyAlgorithm
	 *            the algorithm used for the secret key
	 */
	public void setSecretKeyAlgorithm(final String secretKeyAlgorithm)
	{
		this.secretKeyAlgorithm = secretKeyAlgorithm;
	}

	/**
	 * Sets the provider for the cryptographic algorithms
	 *
	 * @param provider
	 *            the provider for the cryptographic algorithms
	 */
	public void setProvider(final String provider)
	{
		this.provider = provider;
	}

	/**
	 * Sets the algorithm used for encryption and decryption
	 *
	 * @param cipherAlgorithm
	 *            the algorithm used for encryption and decryption
	 */
	public void setCipherAlgorithm(final String cipherAlgorithm)
	{
		this.cipherAlgorithm = cipherAlgorithm;
	}

	/**
	 * Sets the initialization vector for the cipher algorithm
	 *
	 * @param iv
	 *            the initialization vector for the cipher algorithm
	 */
	public void setIv(final byte[] iv)
	{
		this.iv = iv;
	}

	@Override
	public boolean equals(final Object o)
	{
		if (o == this)
		{
			return true;
		}
		if (!(o instanceof SharedSecretInfo other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getPrivateKeyInfo(), other.getPrivateKeyInfo())
			&& Objects.equals(getPublicKeyInfo(), other.getPublicKeyInfo())
			&& Objects.equals(getKeyAgreementAlgorithm(), other.getKeyAgreementAlgorithm())
			&& Objects.equals(getSecretKeyAlgorithm(), other.getSecretKeyAlgorithm())
			&& Objects.equals(getProvider(), other.getProvider())
			&& Objects.equals(getCipherAlgorithm(), other.getCipherAlgorithm())
			&& Arrays.equals(getIv(), other.getIv());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getPrivateKeyInfo(), getPublicKeyInfo(), getKeyAgreementAlgorithm(),
			getSecretKeyAlgorithm(), getProvider(), getCipherAlgorithm(), Arrays.hashCode(getIv()));
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link SharedSecretInfo}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link SharedSecretInfo}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof SharedSecretInfo;
	}

	@Override
	public String toString()
	{
		return "SharedSecretInfo(privateKeyInfo=" + this.getPrivateKeyInfo() + ", publicKeyInfo="
			+ this.getPublicKeyInfo() + ", keyAgreementAlgorithm=" + this.getKeyAgreementAlgorithm()
			+ ", secretKeyAlgorithm=" + this.getSecretKeyAlgorithm() + ", provider="
			+ this.getProvider() + ", cipherAlgorithm=" + this.getCipherAlgorithm() + ", iv="
			+ Arrays.toString(this.getIv()) + ")";
	}

	/**
	 * Creates a new {@link SharedSecretInfo} in which no field is set
	 */
	public SharedSecretInfo()
	{
	}

	/**
	 * Creates a new {@link SharedSecretInfo} from the given values
	 *
	 * @param privateKeyInfo
	 *            information about the private key
	 * @param publicKeyInfo
	 *            information about the public key
	 * @param keyAgreementAlgorithm
	 *            the algorithm used for key agreement
	 * @param secretKeyAlgorithm
	 *            the algorithm used for the secret key
	 * @param provider
	 *            the provider for the cryptographic algorithms
	 * @param cipherAlgorithm
	 *            the algorithm used for encryption and decryption
	 * @param iv
	 *            the initialization vector for the cipher algorithm
	 */
	public SharedSecretInfo(final KeyInfo privateKeyInfo, final KeyInfo publicKeyInfo,
		final String keyAgreementAlgorithm, final String secretKeyAlgorithm, final String provider,
		final String cipherAlgorithm, final byte[] iv)
	{
		this.privateKeyInfo = privateKeyInfo;
		this.publicKeyInfo = publicKeyInfo;
		this.keyAgreementAlgorithm = keyAgreementAlgorithm;
		this.secretKeyAlgorithm = secretKeyAlgorithm;
		this.provider = provider;
		this.cipherAlgorithm = cipherAlgorithm;
		this.iv = iv;
	}
}
