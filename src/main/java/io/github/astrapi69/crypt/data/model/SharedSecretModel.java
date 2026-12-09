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

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Objects;

/**
 * The class {@code SharedSecretModel} represents a model for storing shared secret information. It
 * contains a private key, a public key, key agreement algorithm, secret key algorithm, security
 * provider, cipher algorithm, and initialization vector (IV).
 * <p>
 * It has a constructor without arguments, one with every field, a builder, getters and setters, and
 * {@code equals}, {@code hashCode} and {@code toString} over every field.
 */
public class SharedSecretModel
{
	/**
	 * The private key used in the key agreement.
	 */
	private PrivateKey privateKey;

	/**
	 * The public key used in the key agreement.
	 */
	private PublicKey publicKey;

	/**
	 * The algorithm used for the key agreement.
	 */
	private String keyAgreementAlgorithm;

	/**
	 * The algorithm used for the secret key.
	 */
	private String secretKeyAlgorithm;

	/**
	 * The security provider used for the cryptographic operations.
	 */
	private String provider;

	/**
	 * The algorithm used for the cipher.
	 */
	private String cipherAlgorithm;

	/**
	 * The initialization vector (IV) used for the cipher.
	 */
	private byte[] iv;

	/**
	 * The builder of {@link SharedSecretModel}, which a subclass extends through its type
	 * parameters
	 *
	 * @param <C>
	 *            the type of the {@link SharedSecretModel} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class SharedSecretModelBuilder<C extends SharedSecretModel, B extends SharedSecretModel.SharedSecretModelBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link SharedSecretModel#builder()} returns one, and a subclass of
		 * {@link SharedSecretModel} builds its own through it
		 */
		public SharedSecretModelBuilder()
		{
		}

		private PrivateKey privateKey;

		private PublicKey publicKey;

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
			SharedSecretModel.SharedSecretModelBuilder.$fillValuesFromInstanceIntoBuilder(instance,
				this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final SharedSecretModel instance,
			final SharedSecretModel.SharedSecretModelBuilder<?, ?> b)
		{
			b.privateKey(instance.privateKey);
			b.publicKey(instance.publicKey);
			b.keyAgreementAlgorithm(instance.keyAgreementAlgorithm);
			b.secretKeyAlgorithm(instance.secretKeyAlgorithm);
			b.provider(instance.provider);
			b.cipherAlgorithm(instance.cipherAlgorithm);
			b.iv(instance.iv);
		}

		/**
		 * Sets the private key used in the key agreement of the {@link SharedSecretModel} this
		 * builder builds
		 *
		 * @param privateKey
		 *            the private key used in the key agreement
		 * @return this builder
		 */
		public B privateKey(final PrivateKey privateKey)
		{
			this.privateKey = privateKey;
			return self();
		}

		/**
		 * Sets the public key used in the key agreement of the {@link SharedSecretModel} this
		 * builder builds
		 *
		 * @param publicKey
		 *            the public key used in the key agreement
		 * @return this builder
		 */
		public B publicKey(final PublicKey publicKey)
		{
			this.publicKey = publicKey;
			return self();
		}

		/**
		 * Sets the algorithm used for the key agreement of the {@link SharedSecretModel} this
		 * builder builds
		 *
		 * @param keyAgreementAlgorithm
		 *            the algorithm used for the key agreement
		 * @return this builder
		 */
		public B keyAgreementAlgorithm(final String keyAgreementAlgorithm)
		{
			this.keyAgreementAlgorithm = keyAgreementAlgorithm;
			return self();
		}

		/**
		 * Sets the algorithm used for the secret key of the {@link SharedSecretModel} this builder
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
		 * Sets the security provider used for the cryptographic operations of the
		 * {@link SharedSecretModel} this builder builds
		 *
		 * @param provider
		 *            the security provider used for the cryptographic operations
		 * @return this builder
		 */
		public B provider(final String provider)
		{
			this.provider = provider;
			return self();
		}

		/**
		 * Sets the algorithm used for the cipher of the {@link SharedSecretModel} this builder
		 * builds
		 *
		 * @param cipherAlgorithm
		 *            the algorithm used for the cipher
		 * @return this builder
		 */
		public B cipherAlgorithm(final String cipherAlgorithm)
		{
			this.cipherAlgorithm = cipherAlgorithm;
			return self();
		}

		/**
		 * Sets the initialization vector (IV) used for the cipher of the {@link SharedSecretModel}
		 * this builder builds
		 *
		 * @param iv
		 *            the initialization vector (IV) used for the cipher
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
		 * Builds a new {@link SharedSecretModel} from the values of this builder
		 *
		 * @return the new {@link SharedSecretModel}
		 */
		public abstract C build();

		@Override
		public String toString()
		{
			return "SharedSecretModel.SharedSecretModelBuilder(privateKey=" + this.privateKey
				+ ", publicKey=" + this.publicKey + ", keyAgreementAlgorithm="
				+ this.keyAgreementAlgorithm + ", secretKeyAlgorithm=" + this.secretKeyAlgorithm
				+ ", provider=" + this.provider + ", cipherAlgorithm=" + this.cipherAlgorithm
				+ ", iv=" + Arrays.toString(this.iv) + ")";
		}
	}

	private static final class SharedSecretModelBuilderImpl
		extends
			SharedSecretModel.SharedSecretModelBuilder<SharedSecretModel, SharedSecretModel.SharedSecretModelBuilderImpl>
	{
		private SharedSecretModelBuilderImpl()
		{
		}

		@Override
		protected SharedSecretModel.SharedSecretModelBuilderImpl self()
		{
			return this;
		}

		@Override
		public SharedSecretModel build()
		{
			return new SharedSecretModel(this);
		}
	}

	/**
	 * Creates a new {@link SharedSecretModel} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected SharedSecretModel(final SharedSecretModel.SharedSecretModelBuilder<?, ?> b)
	{
		this.privateKey = b.privateKey;
		this.publicKey = b.publicKey;
		this.keyAgreementAlgorithm = b.keyAgreementAlgorithm;
		this.secretKeyAlgorithm = b.secretKeyAlgorithm;
		this.provider = b.provider;
		this.cipherAlgorithm = b.cipherAlgorithm;
		this.iv = b.iv;
	}

	/**
	 * Creates a new, empty builder of {@link SharedSecretModel}
	 *
	 * @return the new builder
	 */
	public static SharedSecretModel.SharedSecretModelBuilder<?, ?> builder()
	{
		return new SharedSecretModel.SharedSecretModelBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link SharedSecretModel}
	 *
	 * @return the new builder
	 */
	public SharedSecretModel.SharedSecretModelBuilder<?, ?> toBuilder()
	{
		return new SharedSecretModel.SharedSecretModelBuilderImpl().$fillValuesFrom(this);
	}

	/**
	 * Returns the private key used in the key agreement
	 *
	 * @return the private key used in the key agreement
	 */
	public PrivateKey getPrivateKey()
	{
		return this.privateKey;
	}

	/**
	 * Returns the public key used in the key agreement
	 *
	 * @return the public key used in the key agreement
	 */
	public PublicKey getPublicKey()
	{
		return this.publicKey;
	}

	/**
	 * Returns the algorithm used for the key agreement
	 *
	 * @return the algorithm used for the key agreement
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
	 * Returns the security provider used for the cryptographic operations
	 *
	 * @return the security provider used for the cryptographic operations
	 */
	public String getProvider()
	{
		return this.provider;
	}

	/**
	 * Returns the algorithm used for the cipher
	 *
	 * @return the algorithm used for the cipher
	 */
	public String getCipherAlgorithm()
	{
		return this.cipherAlgorithm;
	}

	/**
	 * Returns the initialization vector (IV) used for the cipher
	 *
	 * @return the initialization vector (IV) used for the cipher
	 */
	public byte[] getIv()
	{
		return this.iv;
	}

	/**
	 * Sets the private key used in the key agreement
	 *
	 * @param privateKey
	 *            the private key used in the key agreement
	 */
	public void setPrivateKey(final PrivateKey privateKey)
	{
		this.privateKey = privateKey;
	}

	/**
	 * Sets the public key used in the key agreement
	 *
	 * @param publicKey
	 *            the public key used in the key agreement
	 */
	public void setPublicKey(final PublicKey publicKey)
	{
		this.publicKey = publicKey;
	}

	/**
	 * Sets the algorithm used for the key agreement
	 *
	 * @param keyAgreementAlgorithm
	 *            the algorithm used for the key agreement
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
	 * Sets the security provider used for the cryptographic operations
	 *
	 * @param provider
	 *            the security provider used for the cryptographic operations
	 */
	public void setProvider(final String provider)
	{
		this.provider = provider;
	}

	/**
	 * Sets the algorithm used for the cipher
	 *
	 * @param cipherAlgorithm
	 *            the algorithm used for the cipher
	 */
	public void setCipherAlgorithm(final String cipherAlgorithm)
	{
		this.cipherAlgorithm = cipherAlgorithm;
	}

	/**
	 * Sets the initialization vector (IV) used for the cipher
	 *
	 * @param iv
	 *            the initialization vector (IV) used for the cipher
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
		if (!(o instanceof SharedSecretModel other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getPrivateKey(), other.getPrivateKey())
			&& Objects.equals(getPublicKey(), other.getPublicKey())
			&& Objects.equals(getKeyAgreementAlgorithm(), other.getKeyAgreementAlgorithm())
			&& Objects.equals(getSecretKeyAlgorithm(), other.getSecretKeyAlgorithm())
			&& Objects.equals(getProvider(), other.getProvider())
			&& Objects.equals(getCipherAlgorithm(), other.getCipherAlgorithm())
			&& Arrays.equals(getIv(), other.getIv());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getPrivateKey(), getPublicKey(), getKeyAgreementAlgorithm(),
			getSecretKeyAlgorithm(), getProvider(), getCipherAlgorithm(), Arrays.hashCode(getIv()));
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link SharedSecretModel}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link SharedSecretModel}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof SharedSecretModel;
	}

	@Override
	public String toString()
	{
		return "SharedSecretModel(privateKey=" + this.getPrivateKey() + ", publicKey="
			+ this.getPublicKey() + ", keyAgreementAlgorithm=" + this.getKeyAgreementAlgorithm()
			+ ", secretKeyAlgorithm=" + this.getSecretKeyAlgorithm() + ", provider="
			+ this.getProvider() + ", cipherAlgorithm=" + this.getCipherAlgorithm() + ", iv="
			+ Arrays.toString(this.getIv()) + ")";
	}

	/**
	 * Creates a new {@link SharedSecretModel} in which no field is set
	 */
	public SharedSecretModel()
	{
	}

	/**
	 * Creates a new {@link SharedSecretModel} from the given values
	 *
	 * @param privateKey
	 *            the private key used in the key agreement
	 * @param publicKey
	 *            the public key used in the key agreement
	 * @param keyAgreementAlgorithm
	 *            the algorithm used for the key agreement
	 * @param secretKeyAlgorithm
	 *            the algorithm used for the secret key
	 * @param provider
	 *            the security provider used for the cryptographic operations
	 * @param cipherAlgorithm
	 *            the algorithm used for the cipher
	 * @param iv
	 *            the initialization vector (IV) used for the cipher
	 */
	public SharedSecretModel(final PrivateKey privateKey, final PublicKey publicKey,
		final String keyAgreementAlgorithm, final String secretKeyAlgorithm, final String provider,
		final String cipherAlgorithm, final byte[] iv)
	{
		this.privateKey = privateKey;
		this.publicKey = publicKey;
		this.keyAgreementAlgorithm = keyAgreementAlgorithm;
		this.secretKeyAlgorithm = secretKeyAlgorithm;
		this.provider = provider;
		this.cipherAlgorithm = cipherAlgorithm;
		this.iv = iv;
	}
}
