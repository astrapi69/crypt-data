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

import java.util.Objects;

/**
 * The class {@link CertificateV1Info} represents all the information for an X.509 V1 certificate
 */
public class CertificateV1Info
{
	/**
	 * Information about the private key
	 */
	private KeyInfo privateKeyInfo;

	/**
	 * Information about the public key
	 */
	private KeyInfo publicKeyInfo;

	/**
	 * The base information from X.509 V1 certificate.
	 */
	private X509CertificateV1Info certificateV1Info;

	/**
	 * The builder of {@link CertificateV1Info}, which a subclass extends through its type
	 * parameters
	 *
	 * @param <C>
	 *            the type of the {@link CertificateV1Info} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class CertificateV1InfoBuilder<C extends CertificateV1Info, B extends CertificateV1Info.CertificateV1InfoBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link CertificateV1Info#builder()} returns one, and a subclass of
		 * {@link CertificateV1Info} builds its own through it
		 */
		public CertificateV1InfoBuilder()
		{
		}

		private KeyInfo privateKeyInfo;

		private KeyInfo publicKeyInfo;

		private X509CertificateV1Info certificateV1Info;

		/**
		 * Takes every value of the given instance into this builder
		 *
		 * @param instance
		 *            the instance whose values this builder takes
		 * @return this builder
		 */
		protected B $fillValuesFrom(final C instance)
		{
			CertificateV1Info.CertificateV1InfoBuilder.$fillValuesFromInstanceIntoBuilder(instance,
				this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final CertificateV1Info instance,
			final CertificateV1Info.CertificateV1InfoBuilder<?, ?> b)
		{
			b.privateKeyInfo(instance.privateKeyInfo);
			b.publicKeyInfo(instance.publicKeyInfo);
			b.certificateV1Info(instance.certificateV1Info);
		}

		/**
		 * Sets information about the private key of the {@link CertificateV1Info} this builder
		 * builds
		 *
		 * @param privateKeyInfo
		 *            information about the private key
		 * @return this builder
		 */
		public B privateKeyInfo(final KeyInfo privateKeyInfo)
		{
			Objects.requireNonNull(privateKeyInfo, "privateKeyInfo is marked non-null but is null");
			this.privateKeyInfo = privateKeyInfo;
			return self();
		}

		/**
		 * Sets information about the public key of the {@link CertificateV1Info} this builder
		 * builds
		 *
		 * @param publicKeyInfo
		 *            information about the public key
		 * @return this builder
		 */
		public B publicKeyInfo(final KeyInfo publicKeyInfo)
		{
			Objects.requireNonNull(publicKeyInfo, "publicKeyInfo is marked non-null but is null");
			this.publicKeyInfo = publicKeyInfo;
			return self();
		}

		/**
		 * Sets the base information from X.509 V1 certificate of the {@link CertificateV1Info} this
		 * builder builds
		 *
		 * @param certificateV1Info
		 *            the base information from X.509 V1 certificate
		 * @return this builder
		 */
		public B certificateV1Info(final X509CertificateV1Info certificateV1Info)
		{
			Objects.requireNonNull(certificateV1Info,
				"certificateV1Info is marked non-null but is null");
			this.certificateV1Info = certificateV1Info;
			return self();
		}

		/**
		 * Returns this builder as the type its setting methods return
		 *
		 * @return this builder
		 */
		protected abstract B self();

		/**
		 * Builds a new {@link CertificateV1Info} from the values of this builder
		 *
		 * @return the new {@link CertificateV1Info}
		 */
		public abstract C build();

		@Override
		public String toString()
		{
			return "CertificateV1Info.CertificateV1InfoBuilder(privateKeyInfo="
				+ this.privateKeyInfo + ", publicKeyInfo=" + this.publicKeyInfo
				+ ", certificateV1Info=" + this.certificateV1Info + ")";
		}
	}

	private static final class CertificateV1InfoBuilderImpl
		extends
			CertificateV1Info.CertificateV1InfoBuilder<CertificateV1Info, CertificateV1Info.CertificateV1InfoBuilderImpl>
	{
		private CertificateV1InfoBuilderImpl()
		{
		}

		@Override
		protected CertificateV1Info.CertificateV1InfoBuilderImpl self()
		{
			return this;
		}

		@Override
		public CertificateV1Info build()
		{
			return new CertificateV1Info(this);
		}
	}

	/**
	 * Creates a new {@link CertificateV1Info} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected CertificateV1Info(final CertificateV1Info.CertificateV1InfoBuilder<?, ?> b)
	{
		this.privateKeyInfo = b.privateKeyInfo;
		Objects.requireNonNull(privateKeyInfo, "privateKeyInfo is marked non-null but is null");
		this.publicKeyInfo = b.publicKeyInfo;
		Objects.requireNonNull(publicKeyInfo, "publicKeyInfo is marked non-null but is null");
		this.certificateV1Info = b.certificateV1Info;
		Objects.requireNonNull(certificateV1Info,
			"certificateV1Info is marked non-null but is null");
	}

	/**
	 * Creates a new, empty builder of {@link CertificateV1Info}
	 *
	 * @return the new builder
	 */
	public static CertificateV1Info.CertificateV1InfoBuilder<?, ?> builder()
	{
		return new CertificateV1Info.CertificateV1InfoBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link CertificateV1Info}
	 *
	 * @return the new builder
	 */
	public CertificateV1Info.CertificateV1InfoBuilder<?, ?> toBuilder()
	{
		return new CertificateV1Info.CertificateV1InfoBuilderImpl().$fillValuesFrom(this);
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
	 * Returns the base information from X.509 V1 certificate
	 *
	 * @return the base information from X.509 V1 certificate
	 */
	public X509CertificateV1Info getCertificateV1Info()
	{
		return this.certificateV1Info;
	}

	/**
	 * Sets information about the private key
	 *
	 * @param privateKeyInfo
	 *            information about the private key
	 */
	public void setPrivateKeyInfo(final KeyInfo privateKeyInfo)
	{
		Objects.requireNonNull(privateKeyInfo, "privateKeyInfo is marked non-null but is null");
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
		Objects.requireNonNull(publicKeyInfo, "publicKeyInfo is marked non-null but is null");
		this.publicKeyInfo = publicKeyInfo;
	}

	/**
	 * Sets the base information from X.509 V1 certificate
	 *
	 * @param certificateV1Info
	 *            the base information from X.509 V1 certificate
	 */
	public void setCertificateV1Info(final X509CertificateV1Info certificateV1Info)
	{
		Objects.requireNonNull(certificateV1Info,
			"certificateV1Info is marked non-null but is null");
		this.certificateV1Info = certificateV1Info;
	}

	@Override
	public boolean equals(final Object o)
	{
		if (o == this)
		{
			return true;
		}
		if (!(o instanceof CertificateV1Info other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getPrivateKeyInfo(), other.getPrivateKeyInfo())
			&& Objects.equals(getPublicKeyInfo(), other.getPublicKeyInfo())
			&& Objects.equals(getCertificateV1Info(), other.getCertificateV1Info());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getPrivateKeyInfo(), getPublicKeyInfo(), getCertificateV1Info());
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link CertificateV1Info}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link CertificateV1Info}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof CertificateV1Info;
	}

	@Override
	public String toString()
	{
		return "CertificateV1Info(privateKeyInfo=" + this.getPrivateKeyInfo() + ", publicKeyInfo="
			+ this.getPublicKeyInfo() + ", certificateV1Info=" + this.getCertificateV1Info() + ")";
	}
}
