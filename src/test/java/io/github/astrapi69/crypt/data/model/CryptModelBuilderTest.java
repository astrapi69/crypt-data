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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Pins the decorator handling of the builder of {@link CryptModel}: the singular {@code decorator},
 * the plural {@code decorators}, {@code clearDecorators} and the list a built model holds, which is
 * immutable and independent of the builder that made it
 */
public class CryptModelBuilderTest
{

	private static CryptObjectDecorator<String> decoratorNumbered(final int number)
	{
		return CryptObjectDecorator.<String> builder().prefix("p" + number).suffix("s" + number)
			.build();
	}

	private static List<CryptObjectDecorator<String>> decoratorsNumberedUpTo(final int count)
	{
		return IntStream.rangeClosed(1, count).mapToObj(CryptModelBuilderTest::decoratorNumbered)
			.toList();
	}

	private static void assertImmutable(final List<CryptObjectDecorator<String>> decorators)
	{
		assertThrows(UnsupportedOperationException.class,
			() -> decorators.add(decoratorNumbered(99)));
	}

	/**
	 * A builder that was given no decorator builds a model with the shared empty list
	 */
	@Test
	public void buildsTheEmptyListWhenNoDecoratorWasAdded()
	{
		CryptModel<Object, String, String> model = CryptModel.<Object, String, String> builder()
			.build();

		assertSame(Collections.emptyList(), model.getDecorators());
	}

	/**
	 * Every decorator added one by one arrives in the built model, in the order it was added, and
	 * the list the model holds cannot be changed
	 *
	 * @param count
	 *            how many decorators are added
	 */
	@ParameterizedTest(name = "{0} decorators added one by one")
	@ValueSource(ints = { 1, 2, 3 })
	public void buildsAnImmutableListOfEveryDecoratorAddedOneByOne(final int count)
	{
		List<CryptObjectDecorator<String>> expected = decoratorsNumberedUpTo(count);
		CryptModel.CryptModelBuilder<Object, String, String, ?, ?> builder = CryptModel
			.<Object, String, String> builder();
		expected.forEach(builder::decorator);

		List<CryptObjectDecorator<String>> actual = builder.build().getDecorators();

		assertEquals(expected, actual);
		assertImmutable(actual);
	}

	/**
	 * Decorators added after a model was built do not reach that model
	 */
	@Test
	public void aBuiltModelDoesNotSeeDecoratorsAddedToItsBuilderLater()
	{
		CryptModel.CryptModelBuilder<Object, String, String, ?, ?> builder = CryptModel
			.<Object, String, String> builder().decorators(decoratorsNumberedUpTo(2));
		CryptModel<Object, String, String> model = builder.build();

		builder.decorator(decoratorNumbered(3));

		assertEquals(decoratorsNumberedUpTo(2), model.getDecorators());
	}

	/**
	 * The plural {@code decorators} adds to what the builder already holds instead of replacing it,
	 * on a fresh builder as well as on one that holds a decorator
	 */
	@Test
	public void decoratorsAddsToTheDecoratorsAlreadyHeld()
	{
		List<CryptObjectDecorator<String>> fromFreshBuilder = CryptModel
			.<Object, String, String> builder().decorators(decoratorsNumberedUpTo(2)).build()
			.getDecorators();
		List<CryptObjectDecorator<String>> afterOneDecorator = CryptModel
			.<Object, String, String> builder().decorator(decoratorNumbered(1))
			.decorators(List.of(decoratorNumbered(2), decoratorNumbered(3))).build()
			.getDecorators();

		assertEquals(decoratorsNumberedUpTo(2), fromFreshBuilder);
		assertEquals(decoratorsNumberedUpTo(3), afterOneDecorator);
	}

	/**
	 * The plural {@code decorators} refuses null with the message the lombok builder gave
	 */
	@Test
	public void decoratorsRefusesNull()
	{
		CryptModel.CryptModelBuilder<Object, String, String, ?, ?> builder = CryptModel
			.<Object, String, String> builder();

		NullPointerException refusal = assertThrows(NullPointerException.class,
			() -> builder.decorators(null));

		assertEquals("decorators cannot be null", refusal.getMessage());
	}

	/**
	 * {@code clearDecorators} removes what was added, and on a builder that holds nothing it
	 * changes nothing
	 */
	@Test
	public void clearDecoratorsLeavesTheBuilderWithoutDecorators()
	{
		CryptModel<Object, String, String> clearedAfterAdding = CryptModel
			.<Object, String, String> builder().decorators(decoratorsNumberedUpTo(2))
			.clearDecorators().build();
		CryptModel<Object, String, String> clearedWhenFresh = CryptModel
			.<Object, String, String> builder().clearDecorators().build();

		assertSame(Collections.emptyList(), clearedAfterAdding.getDecorators());
		assertSame(Collections.emptyList(), clearedWhenFresh.getDecorators());
	}

	/**
	 * {@code toBuilder} carries the decorators of the model over, and reads a model whose
	 * decorators are null as one without decorators
	 */
	@Test
	public void toBuilderCarriesTheDecoratorsOver()
	{
		CryptModel<Object, String, String> withDecorators = CryptModel
			.<Object, String, String> builder().decorators(decoratorsNumberedUpTo(2)).build();
		CryptModel<Object, String, String> withoutDecorators = new CryptModel<>();

		assertEquals(decoratorsNumberedUpTo(2), withDecorators.toBuilder().build().getDecorators());
		assertSame(Collections.emptyList(), withoutDecorators.toBuilder().build().getDecorators());
	}

	/**
	 * A setter on the model replaces the list it holds, so a model can be given a list it may
	 * change afterwards
	 */
	@Test
	public void setDecoratorsReplacesTheListTheModelHolds()
	{
		CryptModel<Object, String, String> model = new CryptModel<>();
		List<CryptObjectDecorator<String>> decorators = new ArrayList<>(decoratorsNumberedUpTo(1));

		model.setDecorators(decorators);

		assertSame(decorators, model.getDecorators());
	}

}
