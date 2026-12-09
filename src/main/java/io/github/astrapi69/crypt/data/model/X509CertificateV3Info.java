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
 * The class {@link X509CertificateV3Info} represents the information for an X.509 V3 certificate.
 */
public class X509CertificateV3Info
{
	/**
	 * The base information from X.509 V1 certificate.
	 */
	private final X509CertificateV1Info certificateV1Info;

	/**
	 * The extensions added in X.509 V3 certificate.
	 */
	private final ExtensionInfo[] extensions;

	/**
	 * The builder of {@link X509CertificateV3Info}, which a subclass extends through its type
	 * parameters
	 *
	 * @param <C>
	 *            the type of the {@link X509CertificateV3Info} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class X509CertificateV3InfoBuilder<C extends X509CertificateV3Info, B extends X509CertificateV3Info.X509CertificateV3InfoBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link X509CertificateV3Info#builder()} returns one, and a
		 * subclass of {@link X509CertificateV3Info} builds its own through it
		 */
		public X509CertificateV3InfoBuilder()
		{
		}

		private X509CertificateV1Info certificateV1Info;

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
			X509CertificateV3Info.X509CertificateV3InfoBuilder
				.$fillValuesFromInstanceIntoBuilder(instance, this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final X509CertificateV3Info instance,
			final X509CertificateV3Info.X509CertificateV3InfoBuilder<?, ?> b)
		{
			b.certificateV1Info(instance.certificateV1Info);
			b.extensions(instance.extensions);
		}

		/**
		 * Sets the base information from X.509 V1 certificate of the {@link X509CertificateV3Info}
		 * this builder builds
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
		 * Sets the extensions added in X.509 V3 certificate of the {@link X509CertificateV3Info}
		 * this builder builds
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
		 * Builds a new {@link X509CertificateV3Info} from the values of this builder
		 *
		 * @return the new {@link X509CertificateV3Info}
		 */
		public abstract C build();

		@Override
		public String toString()
		{
			return "X509CertificateV3Info.X509CertificateV3InfoBuilder(certificateV1Info="
				+ this.certificateV1Info + ", extensions=" + Arrays.deepToString(this.extensions)
				+ ")";
		}
	}

	private static final class X509CertificateV3InfoBuilderImpl
		extends
			X509CertificateV3Info.X509CertificateV3InfoBuilder<X509CertificateV3Info, X509CertificateV3Info.X509CertificateV3InfoBuilderImpl>
	{
		private X509CertificateV3InfoBuilderImpl()
		{
		}

		@Override
		protected X509CertificateV3Info.X509CertificateV3InfoBuilderImpl self()
		{
			return this;
		}

		@Override
		public X509CertificateV3Info build()
		{
			return new X509CertificateV3Info(this);
		}
	}

	/**
	 * Creates a new {@link X509CertificateV3Info} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected X509CertificateV3Info(
		final X509CertificateV3Info.X509CertificateV3InfoBuilder<?, ?> b)
	{
		this.certificateV1Info = b.certificateV1Info;
		Objects.requireNonNull(certificateV1Info,
			"certificateV1Info is marked non-null but is null");
		this.extensions = b.extensions;
	}

	/**
	 * Creates a new, empty builder of {@link X509CertificateV3Info}
	 *
	 * @return the new builder
	 */
	public static X509CertificateV3Info.X509CertificateV3InfoBuilder<?, ?> builder()
	{
		return new X509CertificateV3Info.X509CertificateV3InfoBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link X509CertificateV3Info}
	 *
	 * @return the new builder
	 */
	public X509CertificateV3Info.X509CertificateV3InfoBuilder<?, ?> toBuilder()
	{
		return new X509CertificateV3Info.X509CertificateV3InfoBuilderImpl().$fillValuesFrom(this);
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
	 * Returns the extensions added in X.509 V3 certificate
	 *
	 * @return the extensions added in X.509 V3 certificate
	 */
	public ExtensionInfo[] getExtensions()
	{
		return this.extensions;
	}

	@Override
	public boolean equals(final Object o)
	{
		if (o == this)
		{
			return true;
		}
		if (!(o instanceof X509CertificateV3Info other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getCertificateV1Info(), other.getCertificateV1Info())
			&& Arrays.deepEquals(getExtensions(), other.getExtensions());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getCertificateV1Info(), Arrays.deepHashCode(getExtensions()));
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link X509CertificateV3Info}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link X509CertificateV3Info}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof X509CertificateV3Info;
	}

	@Override
	public String toString()
	{
		return "X509CertificateV3Info(certificateV1Info=" + this.getCertificateV1Info()
			+ ", extensions=" + Arrays.deepToString(this.getExtensions()) + ")";
	}
}
