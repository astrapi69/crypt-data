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

import java.time.ZonedDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Objects;

/**
 * Data class representing the validity period with start and end times.
 */
public class Validity
{
	/**
	 * The end time of the validity period.
	 */
	private final ZonedDateTime notAfter;

	/**
	 * The start time of the validity period.
	 */
	private final ZonedDateTime notBefore;

	/**
	 * Calculates the number of days between the notBefore and notAfter dates.
	 *
	 * @return the number of days between notBefore and notAfter.
	 */
	public long getValidityInDays()
	{
		return ChronoUnit.DAYS.between(notBefore, notAfter);
	}

	/**
	 * The builder of {@link Validity}, which a subclass extends through its type parameters
	 *
	 * @param <C>
	 *            the type of the {@link Validity} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class ValidityBuilder<C extends Validity, B extends Validity.ValidityBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link Validity#builder()} returns one, and a subclass of
		 * {@link Validity} builds its own through it
		 */
		public ValidityBuilder()
		{
		}

		private ZonedDateTime notAfter;

		private ZonedDateTime notBefore;

		/**
		 * Takes every value of the given instance into this builder
		 *
		 * @param instance
		 *            the instance whose values this builder takes
		 * @return this builder
		 */
		protected B $fillValuesFrom(final C instance)
		{
			Validity.ValidityBuilder.$fillValuesFromInstanceIntoBuilder(instance, this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final Validity instance,
			final Validity.ValidityBuilder<?, ?> b)
		{
			b.notAfter(instance.notAfter);
			b.notBefore(instance.notBefore);
		}

		/**
		 * Sets the end time of the validity period of the {@link Validity} this builder builds
		 *
		 * @param notAfter
		 *            the end time of the validity period
		 * @return this builder
		 */
		public B notAfter(final ZonedDateTime notAfter)
		{
			Objects.requireNonNull(notAfter, "notAfter is marked non-null but is null");
			this.notAfter = notAfter;
			return self();
		}

		/**
		 * Sets the start time of the validity period of the {@link Validity} this builder builds
		 *
		 * @param notBefore
		 *            the start time of the validity period
		 * @return this builder
		 */
		public B notBefore(final ZonedDateTime notBefore)
		{
			Objects.requireNonNull(notBefore, "notBefore is marked non-null but is null");
			this.notBefore = notBefore;
			return self();
		}

		/**
		 * Returns this builder as the type its setting methods return
		 *
		 * @return this builder
		 */
		protected abstract B self();

		/**
		 * Builds a new {@link Validity} from the values of this builder
		 *
		 * @return the new {@link Validity}
		 */
		public abstract C build();

		@Override
		public String toString()
		{
			return "Validity.ValidityBuilder(notAfter=" + this.notAfter + ", notBefore="
				+ this.notBefore + ")";
		}
	}

	private static final class ValidityBuilderImpl
		extends
			Validity.ValidityBuilder<Validity, Validity.ValidityBuilderImpl>
	{
		private ValidityBuilderImpl()
		{
		}

		@Override
		protected Validity.ValidityBuilderImpl self()
		{
			return this;
		}

		@Override
		public Validity build()
		{
			return new Validity(this);
		}
	}

	/**
	 * Creates a new {@link Validity} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected Validity(final Validity.ValidityBuilder<?, ?> b)
	{
		this.notAfter = b.notAfter;
		Objects.requireNonNull(notAfter, "notAfter is marked non-null but is null");
		this.notBefore = b.notBefore;
		Objects.requireNonNull(notBefore, "notBefore is marked non-null but is null");
	}

	/**
	 * Creates a new, empty builder of {@link Validity}
	 *
	 * @return the new builder
	 */
	public static Validity.ValidityBuilder<?, ?> builder()
	{
		return new Validity.ValidityBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link Validity}
	 *
	 * @return the new builder
	 */
	public Validity.ValidityBuilder<?, ?> toBuilder()
	{
		return new Validity.ValidityBuilderImpl().$fillValuesFrom(this);
	}

	/**
	 * Returns the end time of the validity period
	 *
	 * @return the end time of the validity period
	 */
	public ZonedDateTime getNotAfter()
	{
		return this.notAfter;
	}

	/**
	 * Returns the start time of the validity period
	 *
	 * @return the start time of the validity period
	 */
	public ZonedDateTime getNotBefore()
	{
		return this.notBefore;
	}

	@Override
	public boolean equals(final Object o)
	{
		if (o == this)
		{
			return true;
		}
		if (!(o instanceof Validity other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getNotAfter(), other.getNotAfter())
			&& Objects.equals(getNotBefore(), other.getNotBefore());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getNotAfter(), getNotBefore());
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link Validity}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link Validity}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof Validity;
	}

	@Override
	public String toString()
	{
		return "Validity(notAfter=" + this.getNotAfter() + ", notBefore=" + this.getNotBefore()
			+ ")";
	}
}
