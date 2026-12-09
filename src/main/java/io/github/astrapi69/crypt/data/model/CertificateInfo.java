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
import java.util.Arrays;
import java.util.Objects;

/**
 * The class {@link CertificateInfo} represents all the information for an X.509 certificate
 */
public class CertificateInfo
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
	 * The distinguished name information of the issuer
	 */
	private DistinguishedNameInfo issuer;

	/**
	 * The serial number of the certificate
	 */
	private BigInteger serial;

	/**
	 * The validity period of the certificate
	 */
	private Validity validity;

	/**
	 * The distinguished name information of the subject
	 */
	private DistinguishedNameInfo subject;

	/**
	 * The signature algorithm used to sign the certificate
	 */
	private String signatureAlgorithm;

	/**
	 * The version of the certificate
	 */
	private Integer version;

	/**
	 * The extensions added in X.509 V3 certificate
	 */
	private ExtensionInfo[] extensions;

	/**
	 * The builder of {@link CertificateInfo}, which a subclass extends through its type parameters
	 *
	 * @param <C>
	 *            the type of the {@link CertificateInfo} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class CertificateInfoBuilder<C extends CertificateInfo, B extends CertificateInfo.CertificateInfoBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link CertificateInfo#builder()} returns one, and a subclass of
		 * {@link CertificateInfo} builds its own through it
		 */
		public CertificateInfoBuilder()
		{
		}

		private KeyInfo privateKeyInfo;

		private KeyInfo publicKeyInfo;

		private DistinguishedNameInfo issuer;

		private BigInteger serial;

		private Validity validity;

		private DistinguishedNameInfo subject;

		private String signatureAlgorithm;

		private Integer version;

		private ExtensionInfo[] extensions;

		/**
		 * Takes every value of the given instance into this builder
		 *
		 * @param instance
		 *            the instance whose values this builder takes
		 * @return this builder
		 */
		protected B $fillValuesFrom(final C instance)
		{
			CertificateInfo.CertificateInfoBuilder.$fillValuesFromInstanceIntoBuilder(instance,
				this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final CertificateInfo instance,
			final CertificateInfo.CertificateInfoBuilder<?, ?> b)
		{
			b.privateKeyInfo(instance.privateKeyInfo);
			b.publicKeyInfo(instance.publicKeyInfo);
			b.issuer(instance.issuer);
			b.serial(instance.serial);
			b.validity(instance.validity);
			b.subject(instance.subject);
			b.signatureAlgorithm(instance.signatureAlgorithm);
			b.version(instance.version);
			b.extensions(instance.extensions);
		}

		/**
		 * Sets information about the private key of the {@link CertificateInfo} this builder builds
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
		 * Sets information about the public key of the {@link CertificateInfo} this builder builds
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
		 * Sets the distinguished name information of the issuer of the {@link CertificateInfo} this
		 * builder builds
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
		 * Sets the serial number of the certificate of the {@link CertificateInfo} this builder
		 * builds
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
		 * Sets the validity period of the certificate of the {@link CertificateInfo} this builder
		 * builds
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
		 * Sets the distinguished name information of the subject of the {@link CertificateInfo}
		 * this builder builds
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
		 * Sets the signature algorithm used to sign the certificate of the {@link CertificateInfo}
		 * this builder builds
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
		 * Sets the version of the certificate of the {@link CertificateInfo} this builder builds
		 *
		 * @param version
		 *            the version of the certificate
		 * @return this builder
		 */
		public B version(final Integer version)
		{
			this.version = version;
			return self();
		}

		/**
		 * Sets the extensions added in X.509 V3 certificate of the {@link CertificateInfo} this
		 * builder builds
		 *
		 * @param extensions
		 *            the extensions added in X.509 V3 certificate
		 * @return this builder
		 */
		public B extensions(final ExtensionInfo[] extensions)
		{
			this.extensions = extensions;
			return self();
		}

		/**
		 * Returns this builder as the type its setting methods return
		 *
		 * @return this builder
		 */
		protected abstract B self();

		/**
		 * Builds a new {@link CertificateInfo} from the values of this builder
		 *
		 * @return the new {@link CertificateInfo}
		 */
		public abstract C build();

		@Override
		public String toString()
		{
			return "CertificateInfo.CertificateInfoBuilder(privateKeyInfo=" + this.privateKeyInfo
				+ ", publicKeyInfo=" + this.publicKeyInfo + ", issuer=" + this.issuer + ", serial="
				+ this.serial + ", validity=" + this.validity + ", subject=" + this.subject
				+ ", signatureAlgorithm=" + this.signatureAlgorithm + ", version=" + this.version
				+ ", extensions=" + Arrays.deepToString(this.extensions) + ")";
		}
	}

	private static final class CertificateInfoBuilderImpl
		extends
			CertificateInfo.CertificateInfoBuilder<CertificateInfo, CertificateInfo.CertificateInfoBuilderImpl>
	{
		private CertificateInfoBuilderImpl()
		{
		}

		@Override
		protected CertificateInfo.CertificateInfoBuilderImpl self()
		{
			return this;
		}

		@Override
		public CertificateInfo build()
		{
			return new CertificateInfo(this);
		}
	}

	/**
	 * Creates a new {@link CertificateInfo} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected CertificateInfo(final CertificateInfo.CertificateInfoBuilder<?, ?> b)
	{
		this.privateKeyInfo = b.privateKeyInfo;
		Objects.requireNonNull(privateKeyInfo, "privateKeyInfo is marked non-null but is null");
		this.publicKeyInfo = b.publicKeyInfo;
		Objects.requireNonNull(publicKeyInfo, "publicKeyInfo is marked non-null but is null");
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
		this.version = b.version;
		this.extensions = b.extensions;
	}

	/**
	 * Creates a new, empty builder of {@link CertificateInfo}
	 *
	 * @return the new builder
	 */
	public static CertificateInfo.CertificateInfoBuilder<?, ?> builder()
	{
		return new CertificateInfo.CertificateInfoBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link CertificateInfo}
	 *
	 * @return the new builder
	 */
	public CertificateInfo.CertificateInfoBuilder<?, ?> toBuilder()
	{
		return new CertificateInfo.CertificateInfoBuilderImpl().$fillValuesFrom(this);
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

	/**
	 * Returns the version of the certificate
	 *
	 * @return the version of the certificate
	 */
	public Integer getVersion()
	{
		return this.version;
	}

	/**
	 * Returns the extensions added in X.509 V3 certificate
	 *
	 * @return the extensions added in X.509 V3 certificate
	 */
	public ExtensionInfo[] getExtensions()
	{
		return this.extensions;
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
	 * Sets the distinguished name information of the issuer
	 *
	 * @param issuer
	 *            the distinguished name information of the issuer
	 */
	public void setIssuer(final DistinguishedNameInfo issuer)
	{
		Objects.requireNonNull(issuer, "issuer is marked non-null but is null");
		this.issuer = issuer;
	}

	/**
	 * Sets the serial number of the certificate
	 *
	 * @param serial
	 *            the serial number of the certificate
	 */
	public void setSerial(final BigInteger serial)
	{
		Objects.requireNonNull(serial, "serial is marked non-null but is null");
		this.serial = serial;
	}

	/**
	 * Sets the validity period of the certificate
	 *
	 * @param validity
	 *            the validity period of the certificate
	 */
	public void setValidity(final Validity validity)
	{
		Objects.requireNonNull(validity, "validity is marked non-null but is null");
		this.validity = validity;
	}

	/**
	 * Sets the distinguished name information of the subject
	 *
	 * @param subject
	 *            the distinguished name information of the subject
	 */
	public void setSubject(final DistinguishedNameInfo subject)
	{
		Objects.requireNonNull(subject, "subject is marked non-null but is null");
		this.subject = subject;
	}

	/**
	 * Sets the signature algorithm used to sign the certificate
	 *
	 * @param signatureAlgorithm
	 *            the signature algorithm used to sign the certificate
	 */
	public void setSignatureAlgorithm(final String signatureAlgorithm)
	{
		Objects.requireNonNull(signatureAlgorithm,
			"signatureAlgorithm is marked non-null but is null");
		this.signatureAlgorithm = signatureAlgorithm;
	}

	/**
	 * Sets the version of the certificate
	 *
	 * @param version
	 *            the version of the certificate
	 */
	public void setVersion(final Integer version)
	{
		this.version = version;
	}

	/**
	 * Sets the extensions added in X.509 V3 certificate
	 *
	 * @param extensions
	 *            the extensions added in X.509 V3 certificate
	 */
	public void setExtensions(final ExtensionInfo[] extensions)
	{
		this.extensions = extensions;
	}

	@Override
	public boolean equals(final Object o)
	{
		if (o == this)
		{
			return true;
		}
		if (!(o instanceof CertificateInfo other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getPrivateKeyInfo(), other.getPrivateKeyInfo())
			&& Objects.equals(getPublicKeyInfo(), other.getPublicKeyInfo())
			&& Objects.equals(getIssuer(), other.getIssuer())
			&& Objects.equals(getSerial(), other.getSerial())
			&& Objects.equals(getValidity(), other.getValidity())
			&& Objects.equals(getSubject(), other.getSubject())
			&& Objects.equals(getSignatureAlgorithm(), other.getSignatureAlgorithm())
			&& Objects.equals(getVersion(), other.getVersion())
			&& Arrays.deepEquals(getExtensions(), other.getExtensions());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getPrivateKeyInfo(), getPublicKeyInfo(), getIssuer(), getSerial(),
			getValidity(), getSubject(), getSignatureAlgorithm(), getVersion(),
			Arrays.deepHashCode(getExtensions()));
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link CertificateInfo}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link CertificateInfo}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof CertificateInfo;
	}

	@Override
	public String toString()
	{
		return "CertificateInfo(privateKeyInfo=" + this.getPrivateKeyInfo() + ", publicKeyInfo="
			+ this.getPublicKeyInfo() + ", issuer=" + this.getIssuer() + ", serial="
			+ this.getSerial() + ", validity=" + this.getValidity() + ", subject="
			+ this.getSubject() + ", signatureAlgorithm=" + this.getSignatureAlgorithm()
			+ ", version=" + this.getVersion() + ", extensions="
			+ Arrays.deepToString(this.getExtensions()) + ")";
	}
}
