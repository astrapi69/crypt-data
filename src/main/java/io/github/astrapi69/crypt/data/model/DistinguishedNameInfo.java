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

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import org.bouncycastle.asn1.x500.X500Name;

/**
 * Data class representing the distinguished name information
 */
public class DistinguishedNameInfo
{
	/**
	 * Shortcut for country code
	 */
	public static final String SHOTCUT_COUNTRY_CODE = "C";

	/**
	 * Shortcut for state
	 */
	public static final String SHORTCUT_STATE = "ST";

	/**
	 * Shortcut for location
	 */
	public static final String SHORTCUT_LOCATION = "L";

	/**
	 * Shortcut for organisation
	 */
	public static final String SHORTCUT_ORGANISATION = "O";

	/**
	 * Shortcut for organisation unit
	 */
	public static final String SHORTCUT_ORGANISATION_UNIT = "OU";

	/**
	 * Shortcut for common name
	 */
	public static final String SHORTCUT_COMMON_NAME = "CN";

	/**
	 * The common name
	 */
	private final String commonName;

	/**
	 * The country code
	 */
	private final String countryCode;

	/**
	 * The location
	 */
	private final String location;

	/**
	 * The organisation name
	 */
	private final String organisation;

	/**
	 * The organisation unit
	 */
	private final String organisationUnit;

	/**
	 * The state
	 */
	private final String state;

	/**
	 * Converts a representable string to a {@link DistinguishedNameInfo} object
	 *
	 * @param representableString
	 *            the string to convert
	 * @return the corresponding {@link DistinguishedNameInfo} object
	 */
	public static DistinguishedNameInfo toDistinguishedNameInfo(String representableString)
	{
		Map<String, String> map = new HashMap<>();
		String[] parts = representableString.split(",");
		for (String part : parts)
		{
			String[] keyValue = part.trim().split("=");
			if (keyValue.length == 2)
			{
				map.put(keyValue[0].trim(), keyValue[1].trim());
			}
		}
		DistinguishedNameInfo distinguishedNameInfo = DistinguishedNameInfo.builder()
			.countryCode(map.get(SHOTCUT_COUNTRY_CODE)).state(map.get(SHORTCUT_STATE))
			.location(map.get(SHORTCUT_LOCATION)).organisation(map.get(SHORTCUT_ORGANISATION))
			.organisationUnit(map.get(SHORTCUT_ORGANISATION_UNIT))
			.commonName(map.get(SHORTCUT_COMMON_NAME)).build();
		return distinguishedNameInfo;
	}

	/**
	 * Converts this {@link DistinguishedNameInfo} object to a representable string
	 *
	 * @return the corresponding string representation of this {@link DistinguishedNameInfo} object
	 */
	public String toRepresentableString()
	{
		return DistinguishedNameInfo.toRepresentableString(this);
	}

	/**
	 * Converts this {@link DistinguishedNameInfo} object to a {@link X500Name} object
	 *
	 * @return the corresponding {@link X500Name} object of this {@link DistinguishedNameInfo}
	 *         object
	 */
	public X500Name toX500Name()
	{
		return new X500Name(toRepresentableString());
	}

	/**
	 * Converts the {@link DistinguishedNameInfo} object to a {@link X500Name} object
	 *
	 * @param distinguishedNameInfo
	 *            the {@link DistinguishedNameInfo} object to convert
	 * @return the corresponding {@link X500Name} object
	 */
	public static X500Name toX500Name(DistinguishedNameInfo distinguishedNameInfo)
	{
		Objects.requireNonNull(distinguishedNameInfo,
			"distinguishedNameInfo is marked non-null but is null");
		return distinguishedNameInfo.toX500Name();
	}

	/**
	 * Converts the {@link DistinguishedNameInfo} object to a representable string
	 *
	 * @param distinguishedNameInfo
	 *            the {@link DistinguishedNameInfo} object to convert
	 * @return the corresponding string representation
	 */
	public static String toRepresentableString(DistinguishedNameInfo distinguishedNameInfo)
	{
		List<String> parts = new ArrayList<>();
		addCertificateValue(parts, SHORTCUT_COMMON_NAME, distinguishedNameInfo.commonName);
		addCertificateValue(parts, SHORTCUT_ORGANISATION_UNIT,
			distinguishedNameInfo.organisationUnit);
		addCertificateValue(parts, SHORTCUT_ORGANISATION, distinguishedNameInfo.organisation);
		addCertificateValue(parts, SHORTCUT_LOCATION, distinguishedNameInfo.location);
		addCertificateValue(parts, SHORTCUT_STATE, distinguishedNameInfo.state);
		addCertificateValue(parts, SHOTCUT_COUNTRY_CODE, distinguishedNameInfo.countryCode);
		return String.join(",", parts);
	}

	/**
	 * Adds the certificate value to the list if it is not null or empty
	 *
	 * @param parts
	 *            the list to add the value to
	 * @param key
	 *            the key representing the certificate field
	 * @param certificateValue
	 *            the value of the certificate field
	 */
	private static void addCertificateValue(List<String> parts, String key, String certificateValue)
	{
		if (certificateValue != null && !certificateValue.isEmpty())
		{
			parts.add(key + "=" + certificateValue);
		}
	}

	/**
	 * The builder of {@link DistinguishedNameInfo}, which a subclass extends through its type
	 * parameters
	 *
	 * @param <C>
	 *            the type of the {@link DistinguishedNameInfo} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class DistinguishedNameInfoBuilder<C extends DistinguishedNameInfo, B extends DistinguishedNameInfo.DistinguishedNameInfoBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link DistinguishedNameInfo#builder()} returns one, and a
		 * subclass of {@link DistinguishedNameInfo} builds its own through it
		 */
		public DistinguishedNameInfoBuilder()
		{
		}

		private String commonName;

		private String countryCode;

		private String location;

		private String organisation;

		private String organisationUnit;

		private String state;

		/**
		 * Takes every value of the given instance into this builder
		 *
		 * @param instance
		 *            the instance whose values this builder takes
		 * @return this builder
		 */
		protected B $fillValuesFrom(final C instance)
		{
			DistinguishedNameInfo.DistinguishedNameInfoBuilder
				.$fillValuesFromInstanceIntoBuilder(instance, this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final DistinguishedNameInfo instance,
			final DistinguishedNameInfo.DistinguishedNameInfoBuilder<?, ?> b)
		{
			b.commonName(instance.commonName);
			b.countryCode(instance.countryCode);
			b.location(instance.location);
			b.organisation(instance.organisation);
			b.organisationUnit(instance.organisationUnit);
			b.state(instance.state);
		}

		/**
		 * Sets the common name of the {@link DistinguishedNameInfo} this builder builds
		 *
		 * @param commonName
		 *            the common name
		 * @return this builder
		 */
		public B commonName(final String commonName)
		{
			this.commonName = commonName;
			return self();
		}

		/**
		 * Sets the country code of the {@link DistinguishedNameInfo} this builder builds
		 *
		 * @param countryCode
		 *            the country code
		 * @return this builder
		 */
		public B countryCode(final String countryCode)
		{
			this.countryCode = countryCode;
			return self();
		}

		/**
		 * Sets the location of the {@link DistinguishedNameInfo} this builder builds
		 *
		 * @param location
		 *            the location
		 * @return this builder
		 */
		public B location(final String location)
		{
			this.location = location;
			return self();
		}

		/**
		 * Sets the organisation name of the {@link DistinguishedNameInfo} this builder builds
		 *
		 * @param organisation
		 *            the organisation name
		 * @return this builder
		 */
		public B organisation(final String organisation)
		{
			this.organisation = organisation;
			return self();
		}

		/**
		 * Sets the organisation unit of the {@link DistinguishedNameInfo} this builder builds
		 *
		 * @param organisationUnit
		 *            the organisation unit
		 * @return this builder
		 */
		public B organisationUnit(final String organisationUnit)
		{
			this.organisationUnit = organisationUnit;
			return self();
		}

		/**
		 * Sets the state of the {@link DistinguishedNameInfo} this builder builds
		 *
		 * @param state
		 *            the state
		 * @return this builder
		 */
		public B state(final String state)
		{
			this.state = state;
			return self();
		}

		/**
		 * Returns this builder as the type its setting methods return
		 *
		 * @return this builder
		 */
		protected abstract B self();

		/**
		 * Builds a new {@link DistinguishedNameInfo} from the values of this builder
		 *
		 * @return the new {@link DistinguishedNameInfo}
		 */
		public abstract C build();

		@Override
		public String toString()
		{
			return "DistinguishedNameInfo.DistinguishedNameInfoBuilder(commonName="
				+ this.commonName + ", countryCode=" + this.countryCode + ", location="
				+ this.location + ", organisation=" + this.organisation + ", organisationUnit="
				+ this.organisationUnit + ", state=" + this.state + ")";
		}
	}

	private static final class DistinguishedNameInfoBuilderImpl
		extends
			DistinguishedNameInfo.DistinguishedNameInfoBuilder<DistinguishedNameInfo, DistinguishedNameInfo.DistinguishedNameInfoBuilderImpl>
	{
		private DistinguishedNameInfoBuilderImpl()
		{
		}

		@Override
		protected DistinguishedNameInfo.DistinguishedNameInfoBuilderImpl self()
		{
			return this;
		}

		@Override
		public DistinguishedNameInfo build()
		{
			return new DistinguishedNameInfo(this);
		}
	}

	/**
	 * Creates a new {@link DistinguishedNameInfo} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected DistinguishedNameInfo(
		final DistinguishedNameInfo.DistinguishedNameInfoBuilder<?, ?> b)
	{
		this.commonName = b.commonName;
		this.countryCode = b.countryCode;
		this.location = b.location;
		this.organisation = b.organisation;
		this.organisationUnit = b.organisationUnit;
		this.state = b.state;
	}

	/**
	 * Creates a new, empty builder of {@link DistinguishedNameInfo}
	 *
	 * @return the new builder
	 */
	public static DistinguishedNameInfo.DistinguishedNameInfoBuilder<?, ?> builder()
	{
		return new DistinguishedNameInfo.DistinguishedNameInfoBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link DistinguishedNameInfo}
	 *
	 * @return the new builder
	 */
	public DistinguishedNameInfo.DistinguishedNameInfoBuilder<?, ?> toBuilder()
	{
		return new DistinguishedNameInfo.DistinguishedNameInfoBuilderImpl().$fillValuesFrom(this);
	}

	/**
	 * Returns the common name
	 *
	 * @return the common name
	 */
	public String getCommonName()
	{
		return this.commonName;
	}

	/**
	 * Returns the country code
	 *
	 * @return the country code
	 */
	public String getCountryCode()
	{
		return this.countryCode;
	}

	/**
	 * Returns the location
	 *
	 * @return the location
	 */
	public String getLocation()
	{
		return this.location;
	}

	/**
	 * Returns the organisation name
	 *
	 * @return the organisation name
	 */
	public String getOrganisation()
	{
		return this.organisation;
	}

	/**
	 * Returns the organisation unit
	 *
	 * @return the organisation unit
	 */
	public String getOrganisationUnit()
	{
		return this.organisationUnit;
	}

	/**
	 * Returns the state
	 *
	 * @return the state
	 */
	public String getState()
	{
		return this.state;
	}

	@Override
	public boolean equals(final Object o)
	{
		if (o == this)
		{
			return true;
		}
		if (!(o instanceof DistinguishedNameInfo other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getCommonName(), other.getCommonName())
			&& Objects.equals(getCountryCode(), other.getCountryCode())
			&& Objects.equals(getLocation(), other.getLocation())
			&& Objects.equals(getOrganisation(), other.getOrganisation())
			&& Objects.equals(getOrganisationUnit(), other.getOrganisationUnit())
			&& Objects.equals(getState(), other.getState());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getCommonName(), getCountryCode(), getLocation(), getOrganisation(),
			getOrganisationUnit(), getState());
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link DistinguishedNameInfo}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link DistinguishedNameInfo}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof DistinguishedNameInfo;
	}

	@Override
	public String toString()
	{
		return "DistinguishedNameInfo(commonName=" + this.getCommonName() + ", countryCode="
			+ this.getCountryCode() + ", location=" + this.getLocation() + ", organisation="
			+ this.getOrganisation() + ", organisationUnit=" + this.getOrganisationUnit()
			+ ", state=" + this.getState() + ")";
	}
}
