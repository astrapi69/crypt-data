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

import java.math.BigInteger;
import java.util.Objects;

/**
 * The class {@link X509CertificateV1Info} represents the information for an X.509 V1 certificate.
 */
public class X509CertificateV1Info
{
	/**
	 * The distinguished name information of the issuer.
	 */
	private final DistinguishedNameInfo issuer;

	/**
	 * The serial number of the certificate.
	 */
	private final BigInteger serial;

	/**
	 * The validity period of the certificate.
	 */
	private final Validity validity;

	/**
	 * The distinguished name information of the subject.
	 */
	private final DistinguishedNameInfo subject;

	/**
	 * The signature algorithm used to sign the certificate.
	 */
	private final String signatureAlgorithm;

	/**
	 * The builder of {@link X509CertificateV1Info}, which a subclass extends through its type
	 * parameters
	 *
	 * @param <C>
	 *            the type of the {@link X509CertificateV1Info} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class X509CertificateV1InfoBuilder<C extends X509CertificateV1Info, B extends X509CertificateV1Info.X509CertificateV1InfoBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link X509CertificateV1Info#builder()} returns one, and a
		 * subclass of {@link X509CertificateV1Info} builds its own through it
		 */
		public X509CertificateV1InfoBuilder()
		{
		}

		private DistinguishedNameInfo issuer;

		private BigInteger serial;

		private Validity validity;

		private DistinguishedNameInfo subject;

		private String signatureAlgorithm;

		/**
		 * Takes every value of the given instance into this builder
		 *
		 * @param instance
		 *            the instance whose values this builder takes
		 * @return this builder
		 */
		protected B $fillValuesFrom(final C instance)
		{
			X509CertificateV1Info.X509CertificateV1InfoBuilder
				.$fillValuesFromInstanceIntoBuilder(instance, this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final X509CertificateV1Info instance,
			final X509CertificateV1Info.X509CertificateV1InfoBuilder<?, ?> b)
		{
			b.issuer(instance.issuer);
			b.serial(instance.serial);
			b.validity(instance.validity);
			b.subject(instance.subject);
			b.signatureAlgorithm(instance.signatureAlgorithm);
		}

		/**
		 * Sets the distinguished name information of the issuer of the
		 * {@link X509CertificateV1Info} this builder builds
		 *
		 * @param issuer
		 *            the distinguished name information of the issuer
		 * @return this builder
		 */
		public B issuer(final DistinguishedNameInfo issuer)
		{
			Objects.requireNonNull(issuer, "issuer is marked non-null but is null");
			this.issuer = issuer;
			return self();
		}

		/**
		 * Sets the serial number of the certificate of the {@link X509CertificateV1Info} this
		 * builder builds
		 *
		 * @param serial
		 *            the serial number of the certificate
		 * @return this builder
		 */
		public B serial(final BigInteger serial)
		{
			Objects.requireNonNull(serial, "serial is marked non-null but is null");
			this.serial = serial;
			return self();
		}

		/**
		 * Sets the validity period of the certificate of the {@link X509CertificateV1Info} this
		 * builder builds
		 *
		 * @param validity
		 *            the validity period of the certificate
		 * @return this builder
		 */
		public B validity(final Validity validity)
		{
			Objects.requireNonNull(validity, "validity is marked non-null but is null");
			this.validity = validity;
			return self();
		}

		/**
		 * Sets the distinguished name information of the subject of the
		 * {@link X509CertificateV1Info} this builder builds
		 *
		 * @param subject
		 *            the distinguished name information of the subject
		 * @return this builder
		 */
		public B subject(final DistinguishedNameInfo subject)
		{
			Objects.requireNonNull(subject, "subject is marked non-null but is null");
			this.subject = subject;
			return self();
		}

		/**
		 * Sets the signature algorithm used to sign the certificate of the
		 * {@link X509CertificateV1Info} this builder builds
		 *
		 * @param signatureAlgorithm
		 *            the signature algorithm used to sign the certificate
		 * @return this builder
		 */
		public B signatureAlgorithm(final String signatureAlgorithm)
		{
			Objects.requireNonNull(signatureAlgorithm,
				"signatureAlgorithm is marked non-null but is null");
			this.signatureAlgorithm = signatureAlgorithm;
			return self();
		}

		/**
		 * Returns this builder as the type its setting methods return
		 *
		 * @return this builder
		 */
		protected abstract B self();

		/**
		 * Builds a new {@link X509CertificateV1Info} from the values of this builder
		 *
		 * @return the new {@link X509CertificateV1Info}
		 */
		public abstract C build();

		@Override
		public String toString()
		{
			return "X509CertificateV1Info.X509CertificateV1InfoBuilder(issuer=" + this.issuer
				+ ", serial=" + this.serial + ", validity=" + this.validity + ", subject="
				+ this.subject + ", signatureAlgorithm=" + this.signatureAlgorithm + ")";
		}
	}

	private static final class X509CertificateV1InfoBuilderImpl
		extends
			X509CertificateV1Info.X509CertificateV1InfoBuilder<X509CertificateV1Info, X509CertificateV1Info.X509CertificateV1InfoBuilderImpl>
	{
		private X509CertificateV1InfoBuilderImpl()
		{
		}

		@Override
		protected X509CertificateV1Info.X509CertificateV1InfoBuilderImpl self()
		{
			return this;
		}

		@Override
		public X509CertificateV1Info build()
		{
			return new X509CertificateV1Info(this);
		}
	}

	/**
	 * Creates a new {@link X509CertificateV1Info} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected X509CertificateV1Info(
		final X509CertificateV1Info.X509CertificateV1InfoBuilder<?, ?> b)
	{
		this.issuer = b.issuer;
		Objects.requireNonNull(issuer, "issuer is marked non-null but is null");
		this.serial = b.serial;
		Objects.requireNonNull(serial, "serial is marked non-null but is null");
		this.validity = b.validity;
		Objects.requireNonNull(validity, "validity is marked non-null but is null");
		this.subject = b.subject;
		Objects.requireNonNull(subject, "subject is marked non-null but is null");
		this.signatureAlgorithm = b.signatureAlgorithm;
		Objects.requireNonNull(signatureAlgorithm,
			"signatureAlgorithm is marked non-null but is null");
	}

	/**
	 * Creates a new, empty builder of {@link X509CertificateV1Info}
	 *
	 * @return the new builder
	 */
	public static X509CertificateV1Info.X509CertificateV1InfoBuilder<?, ?> builder()
	{
		return new X509CertificateV1Info.X509CertificateV1InfoBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link X509CertificateV1Info}
	 *
	 * @return the new builder
	 */
	public X509CertificateV1Info.X509CertificateV1InfoBuilder<?, ?> toBuilder()
	{
		return new X509CertificateV1Info.X509CertificateV1InfoBuilderImpl().$fillValuesFrom(this);
	}

	/**
	 * Returns the distinguished name information of the issuer
	 *
	 * @return the distinguished name information of the issuer
	 */
	public DistinguishedNameInfo getIssuer()
	{
		return this.issuer;
	}

	/**
	 * Returns the serial number of the certificate
	 *
	 * @return the serial number of the certificate
	 */
	public BigInteger getSerial()
	{
		return this.serial;
	}

	/**
	 * Returns the validity period of the certificate
	 *
	 * @return the validity period of the certificate
	 */
	public Validity getValidity()
	{
		return this.validity;
	}

	/**
	 * Returns the distinguished name information of the subject
	 *
	 * @return the distinguished name information of the subject
	 */
	public DistinguishedNameInfo getSubject()
	{
		return this.subject;
	}

	/**
	 * Returns the signature algorithm used to sign the certificate
	 *
	 * @return the signature algorithm used to sign the certificate
	 */
	public String getSignatureAlgorithm()
	{
		return this.signatureAlgorithm;
	}

	@Override
	public boolean equals(final Object o)
	{
		if (o == this)
		{
			return true;
		}
		if (!(o instanceof X509CertificateV1Info other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getIssuer(), other.getIssuer())
			&& Objects.equals(getSerial(), other.getSerial())
			&& Objects.equals(getValidity(), other.getValidity())
			&& Objects.equals(getSubject(), other.getSubject())
			&& Objects.equals(getSignatureAlgorithm(), other.getSignatureAlgorithm());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getIssuer(), getSerial(), getValidity(), getSubject(),
			getSignatureAlgorithm());
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link X509CertificateV1Info}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link X509CertificateV1Info}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof X509CertificateV1Info;
	}

	@Override
	public String toString()
	{
		return "X509CertificateV1Info(issuer=" + this.getIssuer() + ", serial=" + this.getSerial()
			+ ", validity=" + this.getValidity() + ", subject=" + this.getSubject()
			+ ", signatureAlgorithm=" + this.getSignatureAlgorithm() + ")";
	}
}
