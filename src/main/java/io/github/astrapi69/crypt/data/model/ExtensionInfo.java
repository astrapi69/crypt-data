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

import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.x509.Extension;

/**
 * Data class representing extension information
 */
public class ExtensionInfo
{
	/**
	 * The identifier of the extension
	 */
	private final String extensionId;

	/**
	 * Indicates whether the extension is critical
	 */
	private final boolean critical;

	/**
	 * The value of the extension
	 */
	private final String value;

	/**
	 * Converts an {@link ExtensionInfo} object to a {@link Extension} object
	 *
	 * @param extensionInfo
	 *            the {@link ExtensionInfo} object to convert
	 * @return the corresponding {@link Extension} object
	 */
	public static Extension toExtension(final ExtensionInfo extensionInfo)
	{
		ASN1ObjectIdentifier oid = new ASN1ObjectIdentifier(extensionInfo.getExtensionId());
		byte[] extensionValue = extensionInfo.getValue().getBytes();
		ASN1OctetString value = new DEROctetString(extensionValue);
		return new Extension(oid, extensionInfo.isCritical(), value);
	}

	/**
	 * Transforms an array of {@link ExtensionInfo} objects to an array of {@link Extension} objects
	 *
	 * @param extensionInfos
	 *            the array of {@link ExtensionInfo} objects
	 * @return an array of {@link Extension} objects
	 */
	public static Extension[] toExtensions(final ExtensionInfo[] extensionInfos)
	{
		Extension[] extensions = new Extension[extensionInfos.length];
		int i = 0;
		for (ExtensionInfo extensionInfo : extensionInfos)
		{
			extensions[i++] = ExtensionInfo.toExtension(extensionInfo);
		}
		return extensions;
	}

	/**
	 * Factory method to create an {@link ExtensionInfo} object from a {@link Extension} object
	 *
	 * @param extension
	 *            the {@link Extension} object to convert
	 * @return the corresponding {@link ExtensionInfo} object
	 */
	public static ExtensionInfo fromExtension(final Extension extension)
	{
		String extensionId = extension.getExtnId().getId();
		boolean critical = extension.isCritical();
		String value = new String(extension.getExtnValue().getOctets());
		return ExtensionInfo.builder().extensionId(extensionId).critical(critical).value(value)
			.build();
	}

	/**
	 * Extracts extension-infos from an {@link X509Certificate} and returns them as a list of
	 * {@link ExtensionInfo} objects
	 *
	 * @param certificate
	 *            the {@link X509Certificate} to extract extensions from
	 * @return a list of {@link ExtensionInfo} objects
	 */
	public static List<ExtensionInfo> extractExtensionInfos(X509Certificate certificate)
	{
		List<ExtensionInfo> extensions = new ArrayList<>();
		Set<String> criticalOIDs = certificate.getCriticalExtensionOIDs();
		if (criticalOIDs != null)
		{
			for (String oid : criticalOIDs)
			{
				byte[] extensionValue = certificate.getExtensionValue(oid);
				Extension extension = new Extension(new ASN1ObjectIdentifier(oid), true,
					new DEROctetString(extensionValue));
				extensions.add(ExtensionInfo.fromExtension(extension));
			}
		}
		Set<String> nonCriticalOIDs = certificate.getNonCriticalExtensionOIDs();
		if (nonCriticalOIDs != null)
		{
			for (String oid : nonCriticalOIDs)
			{
				byte[] extensionValue = certificate.getExtensionValue(oid);
				Extension extension = new Extension(new ASN1ObjectIdentifier(oid), false,
					new DEROctetString(extensionValue));
				extensions.add(ExtensionInfo.fromExtension(extension));
			}
		}
		return extensions;
	}

	/**
	 * Extracts extension-infos from an {@link X509Certificate} and returns them as an array of
	 * {@link ExtensionInfo} objects
	 *
	 * @param certificate
	 *            the {@link X509Certificate} to extract extensions from
	 * @return an array of {@link ExtensionInfo} objects
	 */
	public static ExtensionInfo[] extractToExtensionInfoArray(X509Certificate certificate)
	{
		return extractExtensionInfos(certificate).toArray(new ExtensionInfo[0]);
	}

	/**
	 * The builder of {@link ExtensionInfo}, which a subclass extends through its type parameters
	 *
	 * @param <C>
	 *            the type of the {@link ExtensionInfo} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class ExtensionInfoBuilder<C extends ExtensionInfo, B extends ExtensionInfo.ExtensionInfoBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link ExtensionInfo#builder()} returns one, and a subclass of
		 * {@link ExtensionInfo} builds its own through it
		 */
		public ExtensionInfoBuilder()
		{
		}

		private String extensionId;

		private boolean critical;

		private String value;

		/**
		 * Takes every value of the given instance into this builder
		 *
		 * @param instance
		 *            the instance whose values this builder takes
		 * @return this builder
		 */
		protected B $fillValuesFrom(final C instance)
		{
			ExtensionInfo.ExtensionInfoBuilder.$fillValuesFromInstanceIntoBuilder(instance, this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final ExtensionInfo instance,
			final ExtensionInfo.ExtensionInfoBuilder<?, ?> b)
		{
			b.extensionId(instance.extensionId);
			b.critical(instance.critical);
			b.value(instance.value);
		}

		/**
		 * Sets the identifier of the extension of the {@link ExtensionInfo} this builder builds
		 *
		 * @param extensionId
		 *            the identifier of the extension
		 * @return this builder
		 */
		public B extensionId(final String extensionId)
		{
			this.extensionId = extensionId;
			return self();
		}

		/**
		 * Sets whether the extension is critical of the {@link ExtensionInfo} this builder builds
		 *
		 * @param critical
		 *            whether the extension is critical
		 * @return this builder
		 */
		public B critical(final boolean critical)
		{
			this.critical = critical;
			return self();
		}

		/**
		 * Sets the value of the extension of the {@link ExtensionInfo} this builder builds
		 *
		 * @param value
		 *            the value of the extension
		 * @return this builder
		 */
		public B value(final String value)
		{
			this.value = value;
			return self();
		}

		/**
		 * Returns this builder as the type its setting methods return
		 *
		 * @return this builder
		 */
		protected abstract B self();

		/**
		 * Builds a new {@link ExtensionInfo} from the values of this builder
		 *
		 * @return the new {@link ExtensionInfo}
		 */
		public abstract C build();

		@Override
		public String toString()
		{
			return "ExtensionInfo.ExtensionInfoBuilder(extensionId=" + this.extensionId
				+ ", critical=" + this.critical + ", value=" + this.value + ")";
		}
	}

	private static final class ExtensionInfoBuilderImpl
		extends
			ExtensionInfo.ExtensionInfoBuilder<ExtensionInfo, ExtensionInfo.ExtensionInfoBuilderImpl>
	{
		private ExtensionInfoBuilderImpl()
		{
		}

		@Override
		protected ExtensionInfo.ExtensionInfoBuilderImpl self()
		{
			return this;
		}

		@Override
		public ExtensionInfo build()
		{
			return new ExtensionInfo(this);
		}
	}

	/**
	 * Creates a new {@link ExtensionInfo} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected ExtensionInfo(final ExtensionInfo.ExtensionInfoBuilder<?, ?> b)
	{
		this.extensionId = b.extensionId;
		this.critical = b.critical;
		this.value = b.value;
	}

	/**
	 * Creates a new, empty builder of {@link ExtensionInfo}
	 *
	 * @return the new builder
	 */
	public static ExtensionInfo.ExtensionInfoBuilder<?, ?> builder()
	{
		return new ExtensionInfo.ExtensionInfoBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link ExtensionInfo}
	 *
	 * @return the new builder
	 */
	public ExtensionInfo.ExtensionInfoBuilder<?, ?> toBuilder()
	{
		return new ExtensionInfo.ExtensionInfoBuilderImpl().$fillValuesFrom(this);
	}

	/**
	 * Returns the identifier of the extension
	 *
	 * @return the identifier of the extension
	 */
	public String getExtensionId()
	{
		return this.extensionId;
	}

	/**
	 * Returns whether the extension is critical
	 *
	 * @return whether the extension is critical
	 */
	public boolean isCritical()
	{
		return this.critical;
	}

	/**
	 * Returns the value of the extension
	 *
	 * @return the value of the extension
	 */
	public String getValue()
	{
		return this.value;
	}

	@Override
	public boolean equals(final Object o)
	{
		if (o == this)
		{
			return true;
		}
		if (!(o instanceof ExtensionInfo other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getExtensionId(), other.getExtensionId())
			&& isCritical() == other.isCritical() && Objects.equals(getValue(), other.getValue());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getExtensionId(), isCritical(), getValue());
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link ExtensionInfo}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link ExtensionInfo}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof ExtensionInfo;
	}

	@Override
	public String toString()
	{
		return "ExtensionInfo(extensionId=" + this.getExtensionId() + ", critical="
			+ this.isCritical() + ", value=" + this.getValue() + ")";
	}
}
