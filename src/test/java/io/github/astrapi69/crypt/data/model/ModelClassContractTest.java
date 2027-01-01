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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.algorithm.Algorithm;
import io.github.astrapi69.crypt.api.key.KeyType;
import io.github.astrapi69.crypt.api.key.PemType;
import io.github.astrapi69.crypt.data.algorithm.CryptoAlgorithm;
import io.github.astrapi69.file.create.model.FileInfo;

/**
 * The contract of the model classes whose members lombok generated up to 13.3 and which are written
 * by hand since #142: every field reaches its getter through the builder, the setter and the
 * constructors, {@code toBuilder} copies every field, {@code equals} and {@code hashCode} tell
 * every field apart, {@code toString} names every field but a password, and a field that was
 * {@code @NonNull} refuses null with lombok's message while every other one takes it. The values of
 * each field come from its type, so a field added to a class is part of the contract without a
 * change here.
 */
class ModelClassContractTest
{

	/** The fields that refuse null, as they were annotated with lombok's {@code @NonNull} */
	private static final Map<Class<?>, Set<String>> NON_NULL_FIELDS = Map.ofEntries(
		Map.entry(AesRsaCryptModel.class, Set.of("encryptedKey", "symmetricKeyEncryptedObject")),
		Map.entry(CertificateInfo.class,
			Set.of("privateKeyInfo", "publicKeyInfo", "issuer", "serial", "validity", "subject",
				"signatureAlgorithm")),
		Map.entry(CertificateV1Info.class,
			Set.of("privateKeyInfo", "publicKeyInfo", "certificateV1Info")),
		Map.entry(CertificateV3Info.class, Set.of("certificateV1Info")),
		Map.entry(CryptModel.class, Set.of()),
		Map.entry(CryptObjectDecorator.class, Set.of("prefix", "suffix")),
		Map.entry(DistinguishedNameInfo.class, Set.of()), Map.entry(ExtensionInfo.class, Set.of()),
		Map.entry(KeyInfo.class, Set.of("keyType", "encoded", "algorithm")),
		Map.entry(KeyModel.class, Set.of("keyType", "encoded", "algorithm")),
		Map.entry(KeyPairInfo.class, Set.of("algorithm")),
		Map.entry(KeyStoreInfo.class, Set.of("fileInfo", "type", "keystorePassword")),
		Map.entry(PemKeyInfo.class, Set.of("keyType", "pemEncoded", "algorithm")),
		Map.entry(PemKeyModel.class, Set.of("keyType", "pemEncoded", "algorithm")),
		Map.entry(SharedSecretInfo.class, Set.of()), Map.entry(SharedSecretModel.class, Set.of()),
		Map.entry(Validity.class, Set.of("notAfter", "notBefore")),
		Map.entry(X509CertificateV1Info.class,
			Set.of("issuer", "serial", "validity", "subject", "signatureAlgorithm")),
		Map.entry(X509CertificateV3Info.class, Set.of("certificateV1Info")));

	/** The fields {@code toString} leaves out, since their value is a password or a key */
	private static final Map<Class<?>, Set<String>> LEFT_OUT_OF_THE_TEXT = Map.of(
		KeyStoreInfo.class, Set.of("keystorePassword"), KeyInfo.class, Set.of("encoded"),
		KeyModel.class, Set.of("encoded"), PemKeyInfo.class, Set.of("pemEncoded"),
		PemKeyModel.class, Set.of("pemEncoded"), CryptModel.class, Set.of("key", "salt"));

	/**
	 * For each class, an instance of a subclass with the same values whose {@code canEqual} says
	 * no, which an instance of the class itself must therefore not equal
	 */
	@SuppressWarnings({ "unchecked", "rawtypes" })
	private static final Map<Class<?>, UnaryOperator<Object>> REFUSING_SUBCLASSES = Map
		.ofEntries(Map.entry(AesRsaCryptModel.class,
			model -> new AesRsaCryptModel(((AesRsaCryptModel)model).toBuilder())
			{
				@Override
				protected boolean canEqual(final Object other)
				{
					return false;
				}
			}), Map.entry(CertificateInfo.class,
				model -> new CertificateInfo(((CertificateInfo)model).toBuilder())
				{
					@Override
					protected boolean canEqual(final Object other)
					{
						return false;
					}
				}),
			Map.entry(CertificateV1Info.class,
				model -> new CertificateV1Info(((CertificateV1Info)model).toBuilder())
				{
					@Override
					protected boolean canEqual(final Object other)
					{
						return false;
					}
				}),
			Map.entry(CertificateV3Info.class,
				model -> new CertificateV3Info(((CertificateV3Info)model).toBuilder())
				{
					@Override
					protected boolean canEqual(final Object other)
					{
						return false;
					}
				}),
			Map.entry(CryptModel.class, model -> new CryptModel(((CryptModel)model).toBuilder())
			{
				@Override
				protected boolean canEqual(final Object other)
				{
					return false;
				}
			}), Map.entry(CryptObjectDecorator.class, model -> {
				CryptObjectDecorator<Object> decorator = (CryptObjectDecorator<Object>)model;
				return new CryptObjectDecorator<Object>(CryptObjectDecorator.<Object> builder()
					.prefix(decorator.getPrefix()).suffix(decorator.getSuffix()))
				{
					@Override
					protected boolean canEqual(final Object other)
					{
						return false;
					}
				};
			}), Map.entry(DistinguishedNameInfo.class,
				model -> new DistinguishedNameInfo(((DistinguishedNameInfo)model).toBuilder())
				{
					@Override
					protected boolean canEqual(final Object other)
					{
						return false;
					}
				}),
			Map.entry(ExtensionInfo.class,
				model -> new ExtensionInfo(((ExtensionInfo)model).toBuilder())
				{
					@Override
					protected boolean canEqual(final Object other)
					{
						return false;
					}
				}),
			Map.entry(KeyInfo.class, model -> new KeyInfo(((KeyInfo)model).toBuilder())
			{
				@Override
				protected boolean canEqual(final Object other)
				{
					return false;
				}
			}), Map.entry(KeyModel.class, model -> new KeyModel(((KeyModel)model).toBuilder())
			{
				@Override
				protected boolean canEqual(final Object other)
				{
					return false;
				}
			}),
			Map.entry(KeyPairInfo.class, model -> new KeyPairInfo(((KeyPairInfo)model).toBuilder())
			{
				@Override
				protected boolean canEqual(final Object other)
				{
					return false;
				}
			}), Map.entry(KeyStoreInfo.class,
				model -> new KeyStoreInfo(((KeyStoreInfo)model).toBuilder())
				{
					@Override
					protected boolean canEqual(final Object other)
					{
						return false;
					}
				}),
			Map.entry(PemKeyInfo.class, model -> new PemKeyInfo(((PemKeyInfo)model).toBuilder())
			{
				@Override
				protected boolean canEqual(final Object other)
				{
					return false;
				}
			}),
			Map.entry(PemKeyModel.class, model -> new PemKeyModel(((PemKeyModel)model).toBuilder())
			{
				@Override
				protected boolean canEqual(final Object other)
				{
					return false;
				}
			}), Map.entry(SharedSecretInfo.class,
				model -> new SharedSecretInfo(((SharedSecretInfo)model).toBuilder())
				{
					@Override
					protected boolean canEqual(final Object other)
					{
						return false;
					}
				}),
			Map.entry(SharedSecretModel.class,
				model -> new SharedSecretModel(((SharedSecretModel)model).toBuilder())
				{
					@Override
					protected boolean canEqual(final Object other)
					{
						return false;
					}
				}),
			Map.entry(Validity.class, model -> new Validity(((Validity)model).toBuilder())
			{
				@Override
				protected boolean canEqual(final Object other)
				{
					return false;
				}
			}), Map.entry(X509CertificateV1Info.class,
				model -> new X509CertificateV1Info(((X509CertificateV1Info)model).toBuilder())
				{
					@Override
					protected boolean canEqual(final Object other)
					{
						return false;
					}
				}),
			Map.entry(X509CertificateV3Info.class,
				model -> new X509CertificateV3Info(((X509CertificateV3Info)model).toBuilder())
				{
					@Override
					protected boolean canEqual(final Object other)
					{
						return false;
					}
				}));

	/** Two key pairs, one for each of the two values a key field takes */
	private static KeyPair[] keyPairs;

	@BeforeAll
	static void generateKeyPairs() throws Exception
	{
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		keyPairs = new KeyPair[] { generator.generateKeyPair(), generator.generateKeyPair() };
	}

	static Stream<Arguments> modelClasses()
	{
		return NON_NULL_FIELDS.keySet().stream()
			.sorted((first, second) -> first.getSimpleName().compareTo(second.getSimpleName()))
			.map(type -> Arguments.of(type.getSimpleName(), type));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("modelClasses")
	@DisplayName("the builder carries every field to its getter")
	void builder_carriesEveryFieldToItsGetter(final String name, final Class<?> type)
		throws Exception
	{
		Object model = build(type, 0, Map.of());

		for (Field field : fields(type))
		{
			assertTrue(Objects.deepEquals(sample(field, 0), get(model, field)),
				field.getName() + " of " + name);
		}
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("modelClasses")
	@DisplayName("toBuilder copies every field into an equal object with the same hash code")
	void toBuilder_copiesEveryField(final String name, final Class<?> type) throws Exception
	{
		Object model = build(type, 0, Map.of());
		Method toBuilder = toBuilderOf(type);
		if (toBuilder == null)
		{
			assertEquals(CryptObjectDecorator.class, type, "only this class has no toBuilder");
			return;
		}

		Object copy = builderType(type).getMethod("build").invoke(toBuilder.invoke(model));

		assertNotSame(model, copy);
		assertEquals(model, copy);
		assertEquals(model.hashCode(), copy.hashCode());
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("modelClasses")
	@DisplayName("equals tells apart two objects that differ in any one field")
	void equals_tellsApartEveryField(final String name, final Class<?> type) throws Exception
	{
		Object model = build(type, 0, Map.of());
		assertEquals(model, build(type, 0, Map.of()));

		for (Field field : fields(type))
		{
			Object changed = build(type, 0, Map.of(field.getName(), sample(field, 1)));

			assertNotEquals(model, changed, field.getName() + " of " + name);
		}
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("modelClasses")
	@DisplayName("hashCode follows the fields: the object and its one-field variants do not all share one hash code")
	void hashCode_followsTheFields(final String name, final Class<?> type) throws Exception
	{
		Set<Integer> hashCodes = new HashSet<>();
		hashCodes.add(build(type, 0, Map.of()).hashCode());

		for (Field field : fields(type))
		{
			hashCodes.add(build(type, 0, Map.of(field.getName(), sample(field, 1))).hashCode());
		}

		assertTrue(hashCodes.size() > 1, name + " gives every variant the hash code " + hashCodes);
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("modelClasses")
	@DisplayName("canEqual accepts an object of the class and refuses an object of another type")
	void canEqual_acceptsAnObjectOfTheClassOnly(final String name, final Class<?> type)
		throws Exception
	{
		Method canEqual = type.getDeclaredMethod("canEqual", Object.class);
		Object model = build(type, 0, Map.of());

		assertTrue((Boolean)canEqual.invoke(model, build(type, 1, Map.of())));
		assertFalse((Boolean)canEqual.invoke(model, name));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("modelClasses")
	@DisplayName("equals holds for the object itself and refuses null, another type and a subclass that refuses")
	void equals_holdsForItself_andRefusesWhatItCannotEqual(final String name, final Class<?> type)
		throws Exception
	{
		Object model = build(type, 0, Map.of());

		assertTrue(model.equals(model));
		assertFalse(model.equals(null));
		assertFalse(model.equals(name));
		assertFalse(model.equals(REFUSING_SUBCLASSES.get(type).apply(model)));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("modelClasses")
	@DisplayName("toString of the object and of its builder names every field but a password or a key")
	void toString_namesEveryField(final String name, final Class<?> type) throws Exception
	{
		Object builder = builderOf(type, 0, Map.of());
		String objectText = builderType(type).getMethod("build").invoke(builder).toString();
		String builderText = builder.toString();

		assertTrue(objectText.startsWith(name + "("), objectText);
		assertTrue(builderText.startsWith(name + "." + name + "Builder("), builderText);
		for (Field field : fields(type))
		{
			boolean named = !LEFT_OUT_OF_THE_TEXT.getOrDefault(type, Set.of())
				.contains(field.getName());
			assertEquals(named, objectText.contains(field.getName() + "="), objectText);
			assertEquals(named, builderText.contains(field.getName() + "="), builderText);
		}
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("modelClasses")
	@DisplayName("a setter, where the class has one, stores its value for the getter")
	void setter_storesItsValueForTheGetter(final String name, final Class<?> type) throws Exception
	{
		Object model = build(type, 0, Map.of());

		for (Field field : fields(type))
		{
			Method setter = setterOf(type, field);
			if (Modifier.isFinal(field.getModifiers()))
			{
				assertEquals(null, setter, field.getName() + " is final and has no setter");
				continue;
			}
			setter.invoke(model, sample(field, 1));

			assertTrue(Objects.deepEquals(sample(field, 1), get(model, field)), field.getName());
		}
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("modelClasses")
	@DisplayName("a field that was @NonNull refuses null in the builder, the build and the setter")
	void nonNullField_refusesNull(final String name, final Class<?> type) throws Exception
	{
		for (String fieldName : NON_NULL_FIELDS.get(type))
		{
			Field field = type.getDeclaredField(fieldName);
			String message = fieldName + " is marked non-null but is null";
			Object builder = builderOf(type, 0, Map.of());
			Method builderMethod = builderType(type).getMethod(fieldName, field.getType());
			Method setter = setterOf(type, field);
			Object model = build(type, 0, Map.of());

			assertEquals(message, causeOf(() -> builderMethod.invoke(builder, (Object)null)));
			assertEquals(message, causeOf(() -> buildWithout(type, fieldName)));
			if (setter != null)
			{
				assertEquals(message, causeOf(() -> setter.invoke(model, (Object)null)));
			}
		}
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("modelClasses")
	@DisplayName("a field that was not @NonNull takes null in the builder and the setter")
	void otherField_takesNull(final String name, final Class<?> type) throws Exception
	{
		for (Field field : fields(type))
		{
			if (field.getType().isPrimitive() || NON_NULL_FIELDS.get(type).contains(field.getName())
				|| field.getType() == List.class)
			{
				continue;
			}
			Map<String, Object> withNull = new HashMap<>();
			withNull.put(field.getName(), null);
			Object model = build(type, 0, withNull);
			assertEquals(null, get(model, field), field.getName());

			Method setter = setterOf(type, field);
			if (setter != null)
			{
				Object other = build(type, 0, Map.of());
				setter.invoke(other, (Object)null);
				assertEquals(model, other, field.getName());
			}
		}
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("modelClasses")
	@DisplayName("a constructor that takes every field builds the same object as the builder")
	void constructorWithEveryField_buildsWhatTheBuilderBuilds(final String name,
		final Class<?> type) throws Exception
	{
		List<Field> fields = fields(type);
		Constructor<?> constructor = Arrays.stream(type.getConstructors())
			.filter(candidate -> candidate.getParameterCount() == fields.size()).findFirst()
			.orElse(null);
		if (constructor == null)
		{
			return;
		}
		Object[] values = new Object[fields.size()];
		for (int index = 0; index < values.length; index++)
		{
			values[index] = sample(fields.get(index), 0);
		}

		assertEquals(build(type, 0, Map.of()), constructor.newInstance(values));
		for (int index = 0; index < values.length; index++)
		{
			if (NON_NULL_FIELDS.get(type).contains(fields.get(index).getName()))
			{
				Object[] withNull = values.clone();
				withNull[index] = null;
				assertEquals(fields.get(index).getName() + " is marked non-null but is null",
					causeOf(() -> constructor.newInstance(withNull)));
			}
		}
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("modelClasses")
	@DisplayName("a constructor without arguments, where the class has one, sets no field")
	void constructorWithoutArguments_setsNoField(final String name, final Class<?> type)
		throws Exception
	{
		Constructor<?> constructor = Arrays.stream(type.getConstructors())
			.filter(candidate -> candidate.getParameterCount() == 0).findFirst().orElse(null);
		if (constructor == null)
		{
			return;
		}
		Object model = constructor.newInstance();

		for (Field field : fields(type))
		{
			Object value = get(model, field);
			assertTrue(value == null || value.equals(0) || value.equals(false),
				field.getName() + " is " + value);
		}
		assertEquals(model, constructor.newInstance());
		assertEquals(model.hashCode(), constructor.newInstance().hashCode());
	}

	/**
	 * The message of the exception the given call throws, unwrapped from reflection
	 */
	private static String causeOf(final ReflectiveCall call)
	{
		Throwable thrown = assertThrows(Throwable.class, call::run);
		if (thrown instanceof InvocationTargetException invocation)
		{
			thrown = invocation.getCause();
		}
		assertEquals(NullPointerException.class, thrown.getClass());
		return thrown.getMessage();
	}

	private static Object buildWithout(final Class<?> type, final String fieldName) throws Exception
	{
		Object builder = type.getMethod("builder").invoke(null);
		for (Field field : fields(type))
		{
			if (!field.getName().equals(fieldName))
			{
				set(type, builder, field, sample(field, 0));
			}
		}
		return builderType(type).getMethod("build").invoke(builder);
	}

	static Object build(final Class<?> type, final int variant, final Map<String, Object> overrides)
		throws Exception
	{
		return builderType(type).getMethod("build").invoke(builderOf(type, variant, overrides));
	}

	private static Object builderOf(final Class<?> type, final int variant,
		final Map<String, Object> overrides) throws Exception
	{
		Object builder = type.getMethod("builder").invoke(null);
		for (Field field : fields(type))
		{
			Object value = overrides.containsKey(field.getName())
				? overrides.get(field.getName())
				: sample(field, variant);
			set(type, builder, field, value);
		}
		return builder;
	}

	private static void set(final Class<?> type, final Object builder, final Field field,
		final Object value) throws Exception
	{
		Class<?> parameterType = field.getType() == List.class ? Collection.class : field.getType();
		Object returned = builderType(type).getMethod(field.getName(), parameterType)
			.invoke(builder, value);

		assertSame(builder, returned, field.getName() + " of the builder of " + type.getSimpleName()
			+ " returns the builder");
	}

	private static Object get(final Object model, final Field field) throws Exception
	{
		String prefix = field.getType() == boolean.class ? "is" : "get";
		return model.getClass().getMethod(prefix + capitalized(field)).invoke(model);
	}

	private static Method setterOf(final Class<?> type, final Field field)
	{
		try
		{
			return type.getMethod("set" + capitalized(field), field.getType());
		}
		catch (NoSuchMethodException absent)
		{
			return null;
		}
	}

	private static Method toBuilderOf(final Class<?> type)
	{
		try
		{
			return type.getMethod("toBuilder");
		}
		catch (NoSuchMethodException absent)
		{
			return null;
		}
	}

	private static String capitalized(final Field field)
	{
		return Character.toUpperCase(field.getName().charAt(0)) + field.getName().substring(1);
	}

	private static Class<?> builderType(final Class<?> type)
	{
		return Arrays.stream(type.getDeclaredClasses())
			.filter(nested -> nested.getSimpleName().equals(type.getSimpleName() + "Builder"))
			.findFirst().orElseThrow();
	}

	static List<Field> fields(final Class<?> type)
	{
		return Arrays.stream(type.getDeclaredFields())
			.filter(field -> !Modifier.isStatic(field.getModifiers()) && !field.isSynthetic())
			.toList();
	}

	/**
	 * One of two values of the type of the given field, which differ from each other and from the
	 * default of the type
	 */
	static Object sample(final Field field, final int variant) throws Exception
	{
		String label = (variant == 0 ? "first-" : "second-") + field.getName();
		Class<?> type = field.getType();
		if (type == String.class || type == Object.class)
		{
			return label;
		}
		if (type == Integer.class || type == int.class)
		{
			return variant + 1;
		}
		if (type == boolean.class)
		{
			return variant == 0;
		}
		if (type == byte[].class)
		{
			return label.getBytes(java.nio.charset.StandardCharsets.UTF_8);
		}
		if (type == char[].class)
		{
			return label.toCharArray();
		}
		if (type == BigInteger.class)
		{
			return BigInteger.valueOf(variant + 1L);
		}
		if (type == ZonedDateTime.class)
		{
			return ZonedDateTime.of(2026, 1, 1 + variant, 0, 0, 0, 0, ZoneOffset.UTC);
		}
		if (type == KeyType.class)
		{
			return KeyType.values()[variant];
		}
		if (type == PemType.class)
		{
			return PemType.values()[variant];
		}
		if (type == Algorithm.class)
		{
			return CryptoAlgorithm.newAlgorithm(variant == 0 ? "AES" : "DES");
		}
		if (type == PrivateKey.class)
		{
			return keyPairs[variant].getPrivate();
		}
		if (type == PublicKey.class)
		{
			return keyPairs[variant].getPublic();
		}
		if (type == FileInfo.class)
		{
			return new FileInfo(label, "/" + label, false);
		}
		if (type == List.class)
		{
			return List.of(build(CryptObjectDecorator.class, variant, Map.of()));
		}
		if (type == ExtensionInfo[].class)
		{
			return new ExtensionInfo[] {
					(ExtensionInfo)build(ExtensionInfo.class, variant, Map.of()) };
		}
		if (NON_NULL_FIELDS.containsKey(type))
		{
			return build(type, variant, Map.of());
		}
		throw new IllegalStateException("no sample for " + type + " of " + field);
	}

	/** A reflective call that may throw */
	@FunctionalInterface
	interface ReflectiveCall
	{
		/**
		 * Runs the call
		 *
		 * @throws Exception
		 *             what the call throws
		 */
		void run() throws Exception;
	}
}
