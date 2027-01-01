## Change log
----------------------

Version 13.5
-------------

A minor release. New: the methods that take a password as a `String` have a counterpart that takes it as `char[]`, and
20 of them are deprecated. Changed: `EncryptedPrivateKeyWriter` protects a private key with PBES2, 600,000 rounds and
AES-256, and the texts of the models that hold a password or a key no longer show one in the clear. Fixed: a missing
password is no longer replaced by a fixed word or the empty one, a file whose new content cannot be made keeps the old
one, and four defects around key files and key stores. The runtime dependencies are those of 13.4.

ADDED:

- every method of `EncryptedPrivateKeyReader`, `EncryptedPrivateKeyWriter`, `KeyStoreExtensions` and `PemObjectReader`
  that took a password only as a `String` takes it as `char[]` too, as do `CipherFactory.newCipher(char[], String,
  byte[], int, int)` and the two `KeySpecFactory.newPBEKeySpec` methods: a caller can overwrite characters once the
  password is not needed any more. The array is left as it is given, and no password at all is refused where one is
  needed; a PEM file that is not protected is read without one. A call that passes `null` itself as the password has to
  say which method it means, `(char[])null`, or it no longer compiles (#189)

CHANGED:

- the javadoc jar is about 4 MB smaller: it holds no web fonts any more, and the pages use the fonts of the system
  (#187)
- the text of a `KeyStoreInfo` and of its builder (`toString()`) names the file and the type of the key store and leaves
  the password out. It ends up in log files and error messages; whoever needs the password calls
  `getKeystorePassword()` as before (#188)
- the texts of `KeyInfo`, `KeyModel`, `PemKeyInfo` and `PemKeyModel` and of their builders name the type and the
  algorithm of the key and leave the key out, and so do the models that hold a `KeyInfo`. The text of a `CryptModel`
  leaves out the key, which can be a password, and the salt. The getters return them as before (#192)
- `KeyStoreExtensions.addAndStorePrivateKey` makes no `String` of the password it is given as `char[]` (#189)
- two copies of a password that are made on the way to a cipher are overwritten: the one in the key specification once
  the key is derived, the one in the derived key once the cipher does not need it any more. This holds for
  `EncryptedPrivateKeyWriter`, for `EncryptedPrivateKeyReader` with a key in DER, and for the password based methods of
  `CipherFactory`, where a cipher of another provider than the JDK keeps its key: some of Bouncy Castle read it again
  after every message. A key in PEM is opened by Bouncy Castle, whose copies stay, and so does the copy made from a
  password given as a `String`. `SecretKeyFactoryExtensions.newSecretKey(char[], String)` overwrites the first and
  leaves its key to the caller (#191, #199)
- `EncryptedPrivateKeyWriter` protects a private key with PBES2: PBKDF2 with HMAC-SHA256 and 600,000 rounds derives the
  key from the password, AES-256 encrypts with it. A file written before is read as before and keeps the protection it
  was written with until its key is written again. A program that is to read a new file has to know PBES2, as OpenSSL
  does. Writing a key, and opening one written this way, takes longer than before, which is what the rounds are for
  (#197)
- build only: Gradle 9.9.4 and version-catalog-update 1.1.3; japicmp 1.1.0 and test-results-complete 1.2 (#198). The
  API compatibility gate compares with 13.4

DEPRECATED:

- the 20 methods of `CipherFactory`, `EncryptedPrivateKeyReader`, `EncryptedPrivateKeyWriter`, `KeySpecFactory`,
  `KeyStoreExtensions`, `KeyStoreFactory` and `PemObjectReader` that take a password as a `String`. Each has a
  counterpart that takes it as `char[]`, which its note names (#194, #201). **Note:** `CipherFactory.newPBECipher` with
  a `String` brings the password into the Unicode form NFC first, its counterpart takes it as it is given.
  `CipherFactory.newCipher(CryptModel)`, where the model carries the password as its key, stays as it is

FIXED:

- a call that is given no password (`null`) is refused with `a password is required`: `KeySpecFactory.newPBEKeySpec`,
  the password based `CipherFactory.newCipher` methods and
  `EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey`, where a fixed word took its place (#193), and
  `CipherFactory.newPBECipher` with a `char[]` and `SecretKeyFactoryExtensions.newSecretKey(char[], String)`, which took
  the empty password (#200). So a missing password went unnoticed, or looked like a wrong one.
  `EncryptedPrivateKeyReader.getPrivateKey` refuses it too for a protected file in DER, where it gave an empty
  `Optional`. What was encrypted without a password opens with the password that took its place:
  `CompoundAlgorithm.PASSWORD` for the first group, an empty array for the second
- when a key, a certificate or a key store cannot be encoded, encrypted or stored, the file that is there stays as it
  was. It was opened first, which empties it, and its new content made after that: `PrivateKeyWriter`,
  `EncryptedPrivateKeyWriter`, `PublicKeyWriter`, `CertificateWriter`, `KeyStoreExtensions.store` and
  `KeyStoreFactory.newKeyStore`. A disk that is full while the file is written still leaves a part of it (#195)
- `EncryptedPrivateKeyReader` opens a key in DER whose algorithm it is not told also where Bouncy Castle is not
  registered as a provider; it ended there with `no such provider: BC`, and `getPrivateKey` gave an empty `Optional`
  (#196)
- `EncryptedPrivateKeyWriter.getPasswordProtectedPrivateKey` opens a key of every algorithm. It is the counterpart of
  `encryptPrivateKeyWithPassword`, which writes any key, and refused each one that is no RSA key with
  `Invalid RSA private key`. It checks the iteration count a file names like `EncryptedPrivateKeyReader` does (#196)
- `KeyStoreExtensions.deleteAlias(File, String, String)` works for a JCEKS key store: it opened every file as JKS and
  ended there with `Invalid keystore format`. The type is now read from the file itself, for JKS, JCEKS and PKCS12; any
  other file is refused with a `KeyStoreException` (#186)
- `KeyStoreFactory.newKeyStore` and `KeyStoreFactory.loadKeyStore` close the file of the key store. It stayed open until
  the garbage collector got to it, and on Windows an open file can neither be replaced nor deleted (#190)

Version 13.4
-------------

A minor release. New: the certificate factory hands out the serial number it draws. Changed: the dependency
updates that were due, three of them majors of the family (file-worker 21.1, silly-strings 10 and
silly-collection 30.0), which bring silly-io 5.0 in place of 3.6, and the model classes, which are written by hand
now. Fixed: the key file reader's answer to an iteration count out of range under Bouncy Castle 1.87, and the
module descriptor, which asked for lombok at run time.

ADDED:

- `CertFactory.newRandomSerialNumber()` is public: a caller that chooses its own validity dates takes the library's
  serial number (158 random bits below a set 159th bit, RFC 5280 section 4.1.2.2) for the overload of
  `newX509CertificateV3` that takes one, instead of copying the rule; the deprecation note of the days overload
  names it (#171)

CHANGED:

- the runtime dependencies file-worker and silly-strings are 21.1 and 10 instead of 19.1 and 9.2 (#159). crypt-data
  calls `FileInfo.toFile` and `StringExtensions.splitByFixedLength` with a length of 64, neither of which changes.
  With them the runtime class path takes silly-io 5.0 instead of 3.6, checksum-up 3.2 instead of 3.1 and
  commons-text 1.15.0 instead of 1.12.0, and no longer holds commons-beanutils, commons-collections 3.2.2,
  commons-logging and jobj-compare, which file-worker 21 does not need; no class of crypt-data uses silly-io or one
  of the four. **Note:** a project that got one of the dropped libraries through crypt-data declares it itself; one
  that uses file-worker, silly-strings or silly-io itself reads their BREAKING changes up to 21.1, 10 and 5.0,
  silly-io being two majors on. `KeyStoreInfo` holds a `FileInfo` of file-worker: `new FileInfo(File)` and
  `FileInfo.toFileInfo(File)` take the parent of the absolute file since file-worker 20.0, so a relative file
  without a parent gets the working directory; nothing else of `FileInfo` changes
- the runtime dependency silly-collection is 30.0 instead of 29.2 (#151). crypt-data calls
  `ListFactory.newArrayList` and `SetFactory.newHashSet`, both unchanged. **Note:** in 30.0 ten `MapFactory`
  methods take `Map.Entry` instead of `KeyValuePair`, and its pom no longer lists silly-bean, which stays on the
  runtime class path of crypt-data as 3.0 through silly-strings; a project that calls `MapFactory` with the
  silly-collection crypt-data brings reads the BREAKING changes of 30.0
- the runtime dependencies Bouncy Castle (bcprov, bcpkix, and bcutil with them) are 1.87 instead of 1.86,
  commons-lang3 3.22.0 instead of 3.21.0 and guava 33.8.0-jre instead of 33.7.2-jre, which brings
  error_prone_annotations 2.52.0 instead of 2.50.0 (#172). The runtime class path holds 25 modules where 13.3.2 had
  29: the twelve named in these three bullets changed, the four named in the first are gone, thirteen are unchanged
  and none is new (`dependencies --configuration runtimeClasspath` of the tag and of develop, compared)
- the 19 classes of the `model` package and `CryptoAlgorithm` are written by hand instead of being generated by
  lombok; constructors, accessors, builders, `toBuilder`, `equals` and `toString` behave as before, `hashCode` is
  computed over the same properties with `Objects.hash`, so its values differ from those of 13.3.2 and of every
  release before (#142)
- build and test only: the tests no longer depend on csv-worker (#157) nor on random-beans (#156), neither of which
  was on the runtime class path, and run with jobj-core 10.0 (#155), while the runtime class path keeps the
  jobj-core 9.1 silly-collection brings, with mockito 5.25.0 and jsoup 1.24.1; the build runs on Gradle 9.9.3 with
  the Spotless plugin 8.12.0, japicmp 0.28.0 and PIT 1.30.2; a javadoc warning breaks the build (#142); the API
  compatibility gate accepts a break in a minor or patch only through a documented entry in
  gradle/api-compatibility-exclusions.gradle, whose list is empty (#161), compares with 13.3.2 (#176) and tries the
  fetch of that baseline again when it fails (#178)

FIXED:

- `EncryptedPrivateKeyReader` refuses a key file in DER form that names an iteration count outside 1 to 10 000 000
  with its `InvalidAlgorithmParameterException` under Bouncy Castle 1.87 as under 1.86. 1.87 bounds the count itself
  while the file is read: a PKCS#12 file with two-key triple DES that named 10 000 001 or 2 147 483 647 iterations
  was answered with an `IOException` before the reader's check was reached. When the read fails, the reader now
  reads the count from the file, and one outside the bound gets the `InvalidAlgorithmParameterException` whatever
  made the read fail; a read that fails for a file whose count is inside the bound, or that names none the reader
  can read, stays the `IOException` it was (#172)
- the module descriptor requires lombok with `static`: lombok is needed to compile the library and not to run it,
  and the published pom does not name it, so a consumer on the module path failed at start with "Module lombok not
  found, required by io.github.astrapisixtynine.crypt.data" unless it added lombok itself (#180)

Version 13.3.2
-------------

A patch release of 13.3.1 with one change: the reader of password protected key files in DER form checks the
iteration count a file names against one bound before it derives a key. Nothing else changes from 13.3.1.

FIXED:

- `EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey` checks the iteration count a key file in DER form
  names against one bound, `EncryptedPrivateKeyReader.MAXIMUM_ITERATION_COUNT` (10 000 000), before it derives a
  key, for the PKCS#12 schemes, the PBES1 schemes and PBES2 with PBKDF2: a count of 0, a negative count or one above
  it is refused with an `InvalidAlgorithmParameterException` that names the count and the range, and so is a scheme
  whose count the reader cannot read. Key files written with the usual counts keep opening (GHSA-x22h-chwm-8xp6)

Version 13.3.1
-------------

A patch release: two reader fixes mystic-crypt-ui waits for, a build that produces the same bytes on every machine,
and the dependency updates that were due. No API change.

CHANGED:

- the runtime class path resolves silly-collection 29.2 instead of 29.1, a minor of the family; nothing else on the
  runtime class path changes (measured with `dependencies --configuration runtimeClasspath` before and after, here
  and in mystic-crypt). Build and test only: jacoco 0.8.16, the lombok Gradle plugin 9.8.3, the versions plugin
  0.67.0, randomizer 10.7, and silly-io 5.0 for the tests - the runtime class path keeps silly-io 3.6, which
  file-worker 19.1 brings
- build only: the jar's manifest and archive entries are written the same on every machine (#139), and the javadoc
  jar builds the same bytes whatever the machine's language, a javadoc error fails the build, and `check` runs the
  javadoc (#143)

FIXED:

- PrivateKeyReader.getPrivateKey(byte[]), and readPrivateKey(File) for a DER file, no longer write a warning with a
  stack trace for every algorithm that does not fit while a later one reads the key: such a probe is logged at FINE,
  with its exception. An RSA key wrote three stack traces to standard error and now writes nothing. When no
  algorithm fits, one warning without a stack trace names all five with the reason each gave, where five stack
  traces stood before; the result is unchanged, an empty Optional respectively null (#144,
  astrapi69/mystic-crypt-ui#968)
- AnyKeyFileReader.readPublicKey reads a PEM public key of ML-DSA-44, ML-DSA-87 and every SLH-DSA parameter set; it
  read ML-DSA-65 alone of them, while the DER shape of the same keys read, so a public key the signatures window of
  mystic-crypt-ui saved could not be loaded back for verifying (#141)
- tests only: the probe output test forks its JVM in English, so it passes on a machine whose language is not
  English (#147)

Version 13.3
-------------

CHANGED:

- the runtime class path resolves commons-collections4 4.6.0 instead of the milestone 4.5.0-M2: silly-collection
  28.2, which declared the milestone, is raised to 29.1, which declares the release. Of silly-collection this
  library calls exactly ListFactory.newArrayList and SetFactory.newHashSet, both unchanged in 29.1; the rest of
  the jump is the Java target, class major 61 to 69, which this build already is (#135)
- build only: an upload refuses a half-configured signing key: GPG_PRIVATE_KEY without GPG_PASSPHRASE,
  or the reverse, used to sign nothing and send a snapshot up without its .asc files while CI stayed
  green (#105)
- build only: the API gate compares across a major that swapped a dependency: the reporting branch
  ignores classes the baseline needs and the new classpath no longer has, instead of refusing to
  compare at all (#103)

DEPRECATED:

- CertFactory.newX509CertificateV3(KeyPair, X500Name, int daysToBeValid, X500Name, String, Extension...): the
  caller should choose the serial number, with the overload that takes a BigInteger serial and the validity
  dates (#118)

FIXED:

- KeyExtensions.toBase64Binary encodes with java.util.Base64 instead of JAXB's DatatypeConverter, with the
  output unchanged character for character (pinned on four vectors, and measured identical over 12020 random
  inputs before the change). With the one call gone, javax.xml.bind:jaxb-api:2.4.0-b180830.0359 - a numbered
  build of a 2.4.0 that was never released - leaves the dependencies, the catalog and the module, and with it
  the runtime class path of every consumer: lethenon shipped the jar in its distribution and mystic-crypt-ui in
  its installer (#133)
- KeyWriter.writeInPemFormat(Key, File), and with it PrivateKeyWriter.writeInPemFormat(PrivateKey, File) and
  PublicKeyWriter.writeInPemFormat(PublicKey, File), returned normally when the key could not be written, for
  example on a full disk: file-worker's StoreFileExtensions.toFile writes through a PrintWriter, which swallows
  the IOException, so the caller believed the key was stored while the file was empty or cut short. The PEM text
  is now written with Files.writeString (US-ASCII), which throws the IOException the method declares; the bytes
  written are the same as before (#125)
- CertFactory.newX509CertificateV3(KeyPair, X500Name, int daysToBeValid, X500Name, String, Extension...) took
  the current time in milliseconds as serial number: two certificates made in one millisecond shared it, and
  anyone who knew roughly when a certificate was made could predict it. It now draws the serial number from
  SecureRandom, 158 random bits below a set 159th bit, so it is positive and takes the 20 octets RFC 5280
  allows (#118)
- the stream methods of CertificateWriter, PrivateKeyWriter, PublicKeyWriter and EncryptedPrivateKeyWriter
  closed the stream only after a successful write: when the write failed, or PrivateKeyWriter refused PKCS_1
  for a key without a traditional form, the stream stayed open, and the File variants left their
  FileOutputStream to the garbage collector. The stream is now closed in every case (#130)
- the Javadoc of EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(File, String) said it returns null
  when it fails; it throws and has never returned null since #24, and now says so and names every exception it
  declares. The javadoc run has no errors any more (three before: an unknown @implNote tag and two
  {@link byte[]}) (#132)

Version 13.2
-------------

SECURITY:

- guava 33.7.2-jre, from 33.7.1-jre, and commons-beanutils, which the runtime class path now resolves to
  1.11.0: both had open high alerts on the runtime class path that 13.1 ships (#106)

CHANGED:

- dependencies are raised by `versionCatalogUpdate`, stable versions only (#106): Bouncy Castle 1.86 (bcprov
  from 1.85.2, bcpkix from 1.85), commons-codec 1.23.0, commons-lang3 3.21.0, crypt-api 10.3, file-worker 19.1,
  mockito 5.24.0, randomizer 10.6, and the plugins lombok 9.8.2, spotless 8.10.4, version-catalog-update 1.1.2,
  versions 0.66.0. version-catalog-update 1.x chooses versions itself; its default took the `-jre` of guava for
  unstable and proposed 999.0.0-HEAD-jre-SNAPSHOT, so the configuration names its own selector

Version 13.1
-------------

ADDED:

- AnyKeyFileReader: reads a private key, a public key or a certificate out of a file without being
  told its shape first - PKCS#8 and the traditional openssl PEM forms, a file holding both halves of
  a pair, the same again as DER, and a public key that arrives inside a certificate. It decodes with
  Bouncy Castle, so keys on curves the JDK's default provider cannot decode read too, and it says
  which file it could not read instead of returning null. Moved here from mystic-crypt-ui, where
  three plugins read their key files through it (#83)

CHANGED:

- mavenLocal() is consulted only when the build is run with -PuseMavenLocal; without it a build no
  longer depends on whatever happens to sit in ~/.m2 (astrapi69/mystic-crypt-ui#475)
- publishing: the release calls nmcp's publish task instead of its deprecated alias (#78), a
  snapshot rehearsal signs exactly like a release, and a release refuses to go out unsigned (#80)
- test classes that wrote into the source tree write into a temporary directory instead; the
  remaining ones are tracked in #54
- meanbean-factories 3.1 for the bean tests, which no longer loses the MeanBean context (#61)

Version 13.0
-------------

BREAKING:

- PrivateKeyWriter refuses KeyFormat.PKCS_1 for a private key that has no traditional form of
  its own - the edwards and montgomery families, Diffie-Hellman and the post-quantum families -
  with an InvalidKeySpecException naming the algorithm, before anything is written. It used to
  write the PKCS#8 file byte for byte and return normally, so a caller got a format it had not
  asked for and could not tell. Merged to develop on 2026-09-06 and deliberately left out of the
  12.3 release (release/12.3 reverts it), which is why this is 13.0 (#42)
- HexExtensions no longer declares org.apache.commons.codec.DecoderException. decodeHex(char[]),
  decodeHex(String) and decodeHexToString(char[]) are built on java.util.HexFormat and refuse input
  that is not hexadecimal with an IllegalArgumentException naming the reason ("string length not
  even: 3", "not a hexadecimal digit: "z" = 122"). commons-codec is an implementation dependency,
  so a consumer could neither catch the old type nor compile a call without adding commons-codec
  itself at a guessed version. Source-incompatible for a caller that catches DecoderException
  explicitly: that catch no longer compiles and goes. The encoding methods produce the same
  output as before, through HexFormat as well (#51)

ADDED:

- HashExtensions#merkleTreeHash(List<byte[]>, HashAlgorithm): the Merkle Tree Hash of RFC 6962
  section 2.1, with 0x00 in front of every leaf and 0x01 in front of every inner node, and the hash
  of nothing for an empty list. Matches the Certificate Transparency reference vectors for one to
  eight leaves. It reads its input without consuming it (#68)

DEPRECATED:

- HashExtensions#getMerkleRootHash: leaves and inner nodes hash alike, so a list of concatenated
  child hashes is a second preimage of the leaves below it; an empty queue gives null; and the
  caller's queue is consumed. Kept unchanged, because changing it would change every existing
  Block hash - whether Block moves to merkleTreeHash is a decision of its own (#68)

CHANGED:

- build only: an API compatibility gate (apiCompatibility, part of check). japicmp compares the
  jar with the last release on Maven Central (apiBaselineVersion in gradle.properties); within the
  same major a binary or source incompatibility fails the build, with a higher major it is
  reported in build/reports/japicmp. It names exactly the #42 and #51 changes when this code is
  built as 12.4-SNAPSHOT (#70)

FIXED:

- Block.data was outside the block hash: setData left getHash() where it was, so two blocks that
  differed only in their data had the same hash. The hash now covers the data, and setData
  recomputes it. A block without data keeps exactly the hash it had before (the data is appended
  after a marker byte only when present), so existing chains without data stay valid; a block
  with data hashes differently than before, which is the fix. equals now compares the data too;
  hashCode is unchanged. A new constructor Block(previousBlockHash, transactions, tries,
  timestamp, data) takes the timestamp as a parameter, so two blocks with the same content have
  the same hash and a third party can recompute it. getLeadingZerosCount() keeps counting zero
  BYTES - one difficulty step is a factor of 256 - and now says so in its Javadoc. (#55)
- BlockTest, AddressTest and TransactionTest register Bouncy Castle themselves. They read a PEM
  key in their setup and relied on another test class having registered the provider first: run
  alone, 23 of their tests failed with "no such provider: BC" while CI was green on the same
  commit. A result that depends on the order the JVM runs classes in is not a result about the
  code (#56)
- two key files that reached develop through #58 are removed and ignored. They were test output
  left in a working tree - the same key pair this repository has published as a fixture since
  2019, in two other formats - and they are what the coverage upload and a scanner both reacted
  to (#63)


Version 12.3
-------------

CHANGED:

- dependency and plugin versions raised through the version catalog, catching up with mystic-crypt:
  checksum-up 3.1 to 3.2, randomizer 10.3 to 10.4, silly-collection 28.1 to 28.2, test-object 9 to
  9.1, jsoup 1.23.1 to 1.23.2, lombok 1.18.46 to 1.18.48, and the build plugins nmcp 1.6.1 to 1.6.2,
  spotless 8.10.0 to 8.10.2 and the PIT engine 1.25.9 to 1.30.0. guava stays on 33.7.1-jre: the
  update tool proposed '999.0.0-HEAD-jre-SNAPSHOT', which is guava's placeholder and not a release
- the changelog gained the section for 7.11 that it never had, reconstructed from the commits
- build only: tagRelease no longer comes from the grgit plugin. It is a plain 'git tag' Exec task
  in gradle/tagging.gradle, the same one mystic-crypt uses, and the org.ajoberstar.grgit plugin is
  dropped from build.gradle and the version catalog. The file had been sitting in the working tree
  uncommitted; wiring it without removing grgit fails, because both register a task named
  tagRelease


ADDED:

- PrivateKeyExtensions#hasTraditionalForm(PrivateKey): whether asking for KeyFormat.PKCS_1 gives
  something other than PKCS#8. RSA, DSA and EC have a traditional form of their own; the edwards
  and montgomery families, DiffieHellman and the post-quantum families do not, and for those the
  request was answered with the PKCS#8 file byte for byte and nothing said. The bytes were right -
  PKCS#1 content under a PRIVATE KEY header is the defect #12 fixed - but the only way to find out
  was to write the key twice and compare. A caller that offers the choice can now ask before
  offering it. (#40)

CHANGED:

- update of dependency crypt-api to the new minor version 10.1

- Every algorithm KeyPairGeneratorAlgorithm names is now driven through PrivateKeyWriter, across
  both file formats and both key formats - 28 of the 30 the enum lists, the two that cannot
  generate a key pair here being XDH, which needs a parameter spec to say which curve, and the
  UNKNOWN placeholder. The set comes from the enum rather than a list written by hand, so an
  algorithm added later joins the tests by existing, and a test asserts that exactly those two are
  left out. X448, ML-KEM and ML-DSA had never been written by any test; RSASSA-PSS turned out to
  have a traditional form and had not been asked. (#40)


Version 12.2
-------------

FIXED:

- CertFactory could not certify an ML-DSA key: naming Bouncy Castle for the content signer makes it
  refuse a key the JDK generated, with "unknown private key passed to ML-DSA". No single provider
  covers the set - Bouncy Castle knows EC curves the JDK does not implement, prime239v1 and
  secp256k1 among them, and the JDK generates post-quantum keys Bouncy Castle will not sign with -
  so the signer asks Bouncy Castle first and lets whichever provider does hold the key answer when
  it cannot. All four signer sites share that one method now. (#33)

  Two of the three overloads had never been able to certify an ML-DSA key; the third could until
  12.1, where #28 made it match the others in the wrong direction. mystic-crypt's keystore command
  is the caller that broke.


Version 12.1
-------------

ADDED:

- PrivateKeyExtensions#toPkcs8PemFormat(PrivateKey), the counterpart of toPemFormat: the PKCS#8
  encoding under the PRIVATE KEY header that names it

CHANGED:

- build only: the Central Portal token is read from centralUsername / centralPassword in
  ~/.gradle/gradle.properties when the environment does not carry it, so a release prepared by
  hand no longer needs the token exported into a shell. CI keeps precedence.
- PrivateKeyExtensions#toPemFormat now says what it does: the traditional form of the key's own
  algorithm. Its javadoc claimed PKCS#1 for every key, and a key with no traditional form of its
  own was written under the PRIVATE KEY header - which means PKCS#8 - over content that had the
  PKCS#8 wrapper stripped. Such a key now keeps its PKCS#8 encoding, so the header and the bytes
  agree.
- PrivateKeyExtensions#generatePublicKey(PrivateKey) derives the public key for every algorithm
  this library can generate a key pair for - RSA, DSA, EC on any curve, Ed25519, Ed448, X25519,
  X448, ML-DSA, ML-KEM and DiffieHellman - instead of answering null for everything but RSA. A null
  meant three things at once: not supported, generation failed, and there is none. What cannot be
  derived is now refused with a message that names the algorithm and lists what can. SLH-DSA is
  among what cannot: its private key parameters hand out the public key as bytes and
  SLHDSAPublicKeyParameters has no public constructor to make parameters of them again. As a
  consequence KeyPairFactory#newKeyPair(PrivateKey) no longer returns a key pair whose public half
  is null. (#25)

FIXED:

- PrivateKeyWriter#write(..., KeyFileFormat.PEM, KeyFormat.PKCS_8) wrote PKCS#1, for every key
  type. It routed through toPemFormat, which is a PKCS#1 method, so the caller got the traditional
  form under the traditional header - and for a key with no traditional form, PKCS#1 content under
  the PKCS#8 header, a file readable as neither. It now writes the PKCS#8 encoding under the
  PRIVATE KEY header. (#12)
- PrivateKeyWriter#write(..., KeyFileFormat.PEM, KeyFormat.PKCS_1) labelled every key
  RSA PRIVATE KEY, because it called fromPKCS1ToPemFormat, which takes bytes rather than a key and
  so cannot tell the algorithm. An EC or DSA key was written under the wrong header. It now goes
  through toPemFormat, which has the key and picks the header that belongs to it. (#12)
- Reading a PEM private key assumed RSA, so a valid EC, DSA, Ed25519, Ed448, X25519 or DH key was
  refused and PrivateKeyReader#validatePrivateKey called it invalid. A PKCS#8 file names its
  algorithm in its algorithm identifier and a traditional file names it in its header, so the
  algorithm is now read from the file. A file that holds no readable private key is still refused,
  and the refusal now names the file and what was found there instead. (#14)
- A DSA key written with KeyFormat.PKCS_1 carried its private exponent alone. A DSA key is a number
  in a group, and the group - p, q and g - lives in the algorithm identifier of the PKCS#8 wrapper,
  so taking the wrapper off dropped it and left a number no reader could make a key out of again.
  PrivateKeyExtensions#toPKCS1Format now returns the structure OpenSSL writes under the
  DSA PRIVATE KEY header, which carries the group and the matching public value. (#15)
- PrivateKeyReader#readPemPrivateKey(String) assumed RSA, the sibling of #14 in the overload that
  takes a string, and refused the PEM format its name and its javadoc promise: only a bare base64
  body was read, because Base64.decode skips the letters of a BEGIN line and decodes them into the
  body. A whole PEM document is now read as one, for every algorithm and for both the traditional
  and the PKCS#8 encoding, and a bare base64 body is read as PKCS#8 first and as the traditional
  RSA body that readPemFileAsBase64 produces second. RSA passed before only because the Bouncy
  Castle RSA key factory also accepts a raw PKCS#1 structure through a PKCS#8 key
  specification. (#19)
- Reading a public key assumed RSA, so a key this library had just written was unreadable for six
  of seven algorithms - and unlike the private key side, where a fallback list saved the DER path,
  both PEM and DER failed. PublicKeyReader#readPemPublicKey(File) and #readPublicKey(byte[]) now
  read the algorithm from the SubjectPublicKeyInfo that carries it. A file that holds no public key
  is refused by name, and a private key file is refused rather than having its public half taken
  out of it. (#23)
- CertFactory#newX509CertificateV3(KeyPair, X500Name, int, X500Name, String, Extension...) built
  its content signer without naming Bouncy Castle, so the JDK provider answered and refused every
  EC curve it does not implement. secp256r1, secp384r1 and secp521r1 passed; prime239v1 and
  secp256k1 did not - and prime239v1 is what Bouncy Castle produces when no curve is named at all,
  so the plainest EC key pair could not be certified. The other three signer sites in the class
  named the provider already; this one now does too. (#28)
- A password protected Ed25519, Ed448, X25519 or DH private key was written but came back as null.
  EncryptedPrivateKeyReader walked a fixed list of four algorithms - RSA, DiffieHellman, DSA, EC -
  and turned running out of guesses into a null, which is also what a wrong password and a file
  holding no key at all produced, so the three could not be told apart. The decrypted content is a
  PKCS#8 structure that names its own algorithm, so it is read from there, and each of the three
  failures now says which one it is. The decryption no longer goes through
  EncryptedPrivateKeyInfo#getKeySpec(Cipher), which refuses a DiffieHellman key outright with
  "Cannot retrieve the PKCS8EncodedKeySpec". (#24)


Version 12.0.0
-------------

CHANGED:

- module-info.java now exports the io.github.astrapi69.crypt.data.key package
  (KeyStoreExtensions, CertificateExtensions and the other key helpers), so JPMS consumers
  such as the mystic-crypt CLI can use it - previously only classpath consumers could.
  Also published standalone as release 11.2 (branch release/11.2: 11.1 plus only this export).
- BREAKING: three public utility classes now declare an explicit private constructor, removing the
  implicit public one they had before: SharedSecretExtensions, SignatureAlgorithmResolver (both
  public non-final, so instantiation AND subclassing break) and ProviderExtensions (already final,
  so only instantiation breaks). All three hold nothing but static methods; nothing in this repo
  instantiated them. This is what raises this release to 12.0.0.
- PrivateKeyReader#getPrivateKey(byte[]) and EncryptedPrivateKeyReader#getPrivateKey(File, String)
  no longer route their result through a local Optional variable. Both walk a list of candidate
  algorithms and returned on the first success, so the local could only ever hold Optional.empty()
  at the fall-through; each branch now returns Optional.of(...) directly and the method ends in
  Optional.empty(). Internal only, no behaviour change.
- test quality: 100% line and 100% branch coverage (also 100% instruction, complexity, method and
  class), up from 99.05%/98.28%, and a 100.00% PIT mutation score (779 of 779 mutants killed, no
  survivors), up from 98%. Coverage was reached by deleting dead code - null guards on values that
  cannot be null, two uncalled methods in a private nested class, a 26-line duplicate of an
  existing method - rather than by adding exclusions or tests without assertions. The last three
  surviving mutants were cleared in the round documented below, not argued away. Measured on the
  release tree: 1019 tests. See mystic-crypt/docs/TESTING.md for the strategy and
  mystic-crypt/docs/COVERAGE_EXCEPTIONS.md for the per-mutant reasoning.

FIXED:

- EncryptedPrivateKeyReader#getKeyPair(File, String) threw a NullPointerException for any file that
  contains no PEM object, because PEMParser#readObject() returns null and the result was
  dereferenced. It now throws PEMException naming the file. PEMException was already declared in the
  method's throws clause and javadoc.
- EncryptedPrivateKeyReader#getKeyPair(File, String) leaked a file descriptor for every malformed
  PEM file (issue #7). The parser was closed with a plain call after readObject(), so a body that
  makes readObject() throw never reached the close and the underlying FileReader stayed open until
  the garbage collector reclaimed it - a caller validating a batch of key files leaked one
  descriptor per rejected file. It now uses try-with-resources, matching PemObjectReader, which was
  already the only other PEM parser site in this library and already did so. The regression test
  counts the /proc/self/fd entries pointing at the parsed file and skips itself where that
  directory does not exist.


Version 11.2
-------------

CHANGED:

- module-info.java exports the io.github.astrapi69.crypt.data.key package. Cut from the release/11.2
  branch as 11.1 plus only this export, so JPMS consumers could pick it up without waiting for the
  breaking changes queued for 12.0.0.


Version 11.1
-------------

CHANGED:

- build only, no library changes: the signing configuration falls back to the local gpg command
  when no key is in the environment, so a release can be prepared by hand, and the README points
  contributors at the shared testing strategy in mystic-crypt/docs/TESTING.md.


Version 11.0.0
-------------

CHANGED:

- BREAKING: minimum required JDK raised from 21 to 25 (LTS), matching crypt-api 10.0.0 and
  mystic-crypt 11.0.0. Published bytecode now targets JDK 25, so consumers on JDK 21-24 can no
  longer load this artifact - hence the major version bump. CI's setup-java updated to match.
- requires crypt-api 10.0.0 (itself JDK 25; no API changes)
- Maven Central publishing switched from AUTOMATIC to USER_MANAGED: CI uploads and validates the
  deployment, release to Central is approved manually in the Central Portal.
- test quality: line coverage 90.7% -> 99.05%, branch coverage 71.0% -> 98.28%, PIT mutation
  score 87% -> 98% (785/797 mutants killed, test strength 99%); every remaining uncovered line and
  surviving mutant has a stated reason. PIT now also emits mutations.xml. The shared testing
  strategy is documented in mystic-crypt/docs/TESTING.md.

FIXED:

- KeyPairInfo#isValid(KeyPairInfo) rejected every correctly-named registered algorithm: the
  registered-KeyPairGenerator check was inverted, so "RSA"/2048 and "EC"/256 were reported
  invalid while unknown or mis-cased names fell through into key-size probing and escaped as an
  InvocationTargetException (which the old KeyPairInfoTest had enshrined as expected). Unknown
  names now simply return false.
- Pkcs11FactoryTest skipped incorrectly: its guard used new File(configPath).exists(), which is
  true for the empty string Gradle forwards when PKCS11_TEST_CONFIG is unset, so the tests ran
  against an empty path and failed instead of skipping. The guard now requires a non-blank path
  that isFile().

Version 10.3
-------------

ADDED:

- new class KemFactory for generic key encapsulation, wrapping the JDK-standard
  javax.crypto.KEM API (JDK 21+); used for ML-KEM (post-quantum key exchange)
- new class Pkcs11Factory for configuring the JDK's built-in SunPKCS11 provider against a
  PKCS#11 module (HSM, smart card, or software token) and opening its keystore; verified
  end-to-end against a real SoftHSM2 test token (provider config, keystore open, on-token EC
  keypair generation, sign/verify)

CHANGED:

- fixed SignatureFactory#verify to return false instead of throwing SignatureException for
  malformed/tampered signature bytes that fail to decode to a valid point
- updated dependencies to their latest available versions (bcpkix/bcprov 1.85, commons-*,
  file-worker 19.0, guava, junit-jupiter/junit-platform-launcher 6.1.3, lombok, mockito,
  randomizer, silly-*, plus several Gradle plugins); pinned jacoco to 0.8.15
- fixed module-info.java for silly-strings/file-worker's renamed JPMS modules and removed the
  now-unused org.checkerframework.checker.qual requirement (guava 33.7.1-jre dropped that
  dependency in favor of jspecify)
- updated FileInfo/FileCreationState imports to their new package following the file-worker
  19.0 move
- added PIT mutation testing (opt-in, run via `./gradlew pitest`), not wired into check/build

Version 10.2
-------------

ADDED:

- new class HkdfExtensions for HKDF (RFC 5869) key derivation, e.g. to properly derive a
  symmetric key from a raw X25519/ECDH shared secret instead of using it directly
- new class SignatureFactory for generic sign/verify with any java.security.Signature
  algorithm (e.g. Ed25519, natively supported by the JDK since JDK 15)
- new class KeyWrapFactory for AES Key Wrap (RFC 3394): wrap/unwrap a key with another key,
  with an implicit integrity check on unwrap. Natively supported by the JDK (SunJCE), no
  Bouncy Castle needed.
- new class ShamirSecretSharingFactory for Shamir's Secret Sharing: split a secret (e.g. a
  symmetric key) into n shares of which any threshold shares reconstruct it, backed by
  Bouncy Castle's org.bouncycastle.crypto.threshold.ShamirSecretSplitter. Note the total
  share count must not exceed the secret length in bytes (a constraint of the underlying BC
  implementation), and combining fewer than threshold shares silently yields a wrong secret
  rather than failing (Shamir's scheme has no built-in integrity check)
- new explicit direct dependency on bcprov-jdk18on (was previously only pulled in
  transitively via bcpkix-jdk18on)

CHANGED:

- deprecated CipherFactory#newPBECipher(char[], int, String): this overload silently derives
  the cipher with the fixed, publicly known CompoundAlgorithm.SALT and the weak
  CompoundAlgorithm.ITERATIONCOUNT (19) instead of a caller-chosen salt/iteration count; use
  the 5-arg overload with an explicit, randomly generated salt and a modern iteration count
  instead
- fixed SignatureFactory#verify to return false instead of throwing SignatureException for
  malformed/tampered signature bytes that fail to decode to a valid point (JDK's Ed25519
  verifier throws in that case rather than just returning false)
- updated dependencies to their latest available versions: bcpkix-jdk18on/bcprov-jdk18on 1.85,
  commons-codec 1.22.1, commons-csv 1.14.1, commons-io 2.22.0, commons-lang3 3.20.0,
  file-worker 19.0, guava 33.7.1-jre, jobj-core 9.1, jsoup 1.23.1, junit-jupiter/
  junit-platform-launcher 6.1.3, lombok 1.18.46, mockito-core 5.23.0, randomizer 10.3,
  silly-collection 28.1, silly-io 3.6, silly-strings 9.2, plus the grgit, lombok and
  version-catalog-update Gradle plugins; pinned jacoco to 0.8.15
- fixed module-info.java: silly-strings/file-worker module names changed with their version
  bumps (now io.github.astrapisixtynine.silly.strings / io.github.astrapisixtynine.file.worker),
  and the now-unused org.checkerframework.checker.qual requirement was removed since guava
  33.7.1-jre no longer depends on checker-qual (it uses jspecify instead)
- updated FileInfo/FileCreationState imports to their new location
  (io.github.astrapi69.file.create.model) following the file-worker 19.0 package move

KNOWN ISSUES:

- not binary compatible with 10.1: KeyStoreInfo#getFileInfo() now returns, and
  KeyStoreInfo.KeyStoreInfoBuilder#fileInfo(FileInfo) now takes,
  io.github.astrapi69.file.create.model.FileInfo instead of
  io.github.astrapi69.file.create.FileInfo, because file-worker 19.0, which this version
  brings, moved that class. Code compiled against 10.1 that calls either method fails at run
  time on 10.2 with NoSuchMethodError, and code that still creates the old FileInfo fails with
  NoClassDefFoundError, since file-worker 19.0 no longer has that class. Recompile against 10.2
  or later with the import changed to io.github.astrapi69.file.create.model.FileInfo. No
  family repository is affected: no published POM of the family declares crypt-data 10 or
  10.1 (measured 2026-11-18).

Version 10.1
-------------

ADDED:

- new test dependency csv-worker in version 1.0

CHANGED:

- update gradle to new version 8.10.2
- update of dependency commons-io dependency version to 2.17.0
- update of dependency file-worker to new version to 17.3
- update of dependency guava version to new version 33.3.1-jre
- update of test dependency junit-jupiter in version 5.11.1
- update of test dependency junit-platform-launcher in version 1.11.1
- upgrade Bouncy Castle from bcpkix-jdk15on 1.70 (EOL) to bcpkix-jdk18on 1.80, fixing known BC
  CVEs (e.g. CVE-2024-29857)
- enabled the -Xlint:deprecation and -Xlint:unchecked compiler flags
- upgrade gradle wrapper to new version 9.7.0
- bumped GitHub Actions to current major versions (checkout@v7, setup-java@v5,
  setup-gradle@v6, codecov-action@v7) to drop the Node.js 20 deprecation warning

FIXED:

- broadened exception handling in KeySizeExtensions to catch RuntimeException instead of only
  InvalidParameterException; BC 1.80's ML-KEM and composite-signature algorithms reject
  plain int-based initialization via UnsupportedOperationException/IllegalArgumentException,
  which the narrower catch let propagate

Version 10
-------------

CHANGED:

- update to jdk version 21

Version 9.7
-------------

ADDED:

- new class SignatureAlgorithmResolver that resolves all valid signature algorithms for corresponding key pair
  algorithm
- new method in class AlgorithmExtensions that retrieves all appropriate algorithms from a given service name
- new validation method in class KeyPairInfo for validation of KeyPair creation
- new method in class AlgorithmExtensions that retrieves all appropriate algorithms from a given service name with the
  corresponding possible key sizes

CHANGED:

- update of gradle-plugin with id 'com.diffplug.spotless' to new beta version 7.0.0.BETA2
- update of dependency commons-lang3 dependency version to 3.17.0
- update of test dependency jobj-core to new major version 9
- update of test dependency mockito-core to new version to 5.13.0
- update of test dependency mockito-junit-jupiter to new version to 5.13.0

Version 9.6
-------------

ADDED:

- new data info class CertificateInfo
- new test dependency mockito-junit-jupiter
- new factory method in class CertFactory with the new data info class CertificateInfo

CHANGED:

- update gradle to new version 8.10
- update gradle plugin with id 'io.freefair.lombok' to new version 8.10
- improved factory method in class KeyPairFactory#newKeyPair(KeyPairInfo)
- update of dependency commons-lang3 dependency version to 3.16.0
- update of dependency file-worker to new version to 17.3
- update of test dependency junit-jupiter in version 5.11.0
- update of test dependency checksum-up to new version 3.1

Version 9.5
-------------

ADDED:

- new extension class KeySizeExtensions
- new extension class AlgorithmExtensions
- new method in class AlgorithmExtensions that validates a service name with a given algorithm
- new method in class AlgorithmExtensions that gets all algorithms from a service name
- new method in class AlgorithmExtensions that gets all service names from a given Provider
- new method for get the supported key sizes from KeyPairGenerator
- new method for get the supported key sizes from KeyGenerator
- new test dependency commons-csv
- new test dependency meanbean-factory
- new factory methods for create new X509Certificate objects

CHANGED:

- removed deprecated class references
- removed deprecated method references
- update of test dependency junit-jupiter in version 5.11.0-RC1

Version 9.4
-------------

ADDED:

- new test dependency jsoup
- new conversion class SharedSecretExtensions for data classes SharedSecretInfo and SharedSecretModel
- new factory methods with SharedSecretInfo and SharedSecretModel in class KeyAgreementFactory
- new resolver method that resolves the algorithm of a given private key byte array in class PrivateKeyExtensions

CHANGED:

- update of dependency crypt-api to the new minor version 9.3
- update of test dependency jobj-contract-verifier to new version 5.2
- update of dependency commons-lang3 dependency version to 3.15.0
- remove of obsolete and unused files

Version 9.3
-------------

CHANGED:

- rename of module from crypt.data to io.github.astrapisixtynine.crypt.data
- update of dependency crypt-api to the new minor version 9.2
- update of dependency commons-codec to the new patch version 1.17.1

Version 9.2
-------------

ADDED:

- new factory method with KeyPair object and the corresponding X509CertificateV3Info in CertFactory

CHANGED:

- remove of misleading field keyPairInfo in data class X509CertificateV1Info
- renamed obsolete class ExtensionInfo to ExtensionModel
- renamed class CertificateInfo to CertificateModel
- deleted deprecated and misspelled class Valitidy

Version 9.1
-------------

ADDED:

- new maven repository for dependency jobj-contract-verifier
- new libs.versions.toml file for new automatic catalog versions update
- new factory methods for create new X509Certificate objects
- new factory methods for create new KeyPair objects
- new data object class KeyPairInfo for create new KeyPair objects
- new data object class KeyStoreInfo for create new KeyStore objects
- new data object class DistinguishedNameInfo for create new DistinguishedName String objects
- new data object class ExtensionInfo for create new Extension objects
- new test dependency junit-jupiter-param in version 5.11.0-M2

CHANGED:

- update gradle to new version 8.9
- update of lombok dependency version to 1.18.34
- update of gradle-plugin dependency 'com.diffplug.spotless:spotless-plugin-gradle' to new minor version 7.0.0.BETA1
- update of dependency commons-codec dependency version to 1.17.0
- update of dependency commons-io dependency version to 2.16.1
- update of dependency file-worker to new version to 17.3
- update of dependency guava version to new version 33.2.1-jre
- update of dependency silly-collection to new version to 27.1
- update of dependency silly-io to new version 3.1
- update of dependency silly-strings to new version 9.1
- update of dependency throwable to new version 3
- update of test dependency jobj-contract-verifier to new version 5.1
- update of test dependency junit-jupiter to new version 5.11.0-M2
- update of test dependency junit-platform-launcher to new version 1.11.0-M2

Version 9
-------------

CHANGED:

- update gradle to new version 8.7
- update of lombok dependency version to 1.18.32
- update of gradle-plugin dependency 'com.github.ben-manes.versions.gradle.plugin' to new version 0.51.0
- update of gradle-plugin dependency 'org.ajoberstar.grgit:grgit-gradle' to new version 5.2.2
- update of gradle-plugin dependency 'com.diffplug.spotless:spotless-plugin-gradle' to new minor version 6.25.0
- update of crypt-api dependency to the new major version 9
- update of dependency commons-codec dependency version to 1.16.1
- update of dependency commons-lang3 dependency version to 3.14.0
- update of dependency commons-io dependency version to 2.16.0
- update of dependency guava version to new version 33.1.0-jre
- update of test dependency jobj-core to new version 8.2
- update of test dependency checksum-up to new version 3
- update of test dependency junit-jupiter-* to new version 5.10.2
- update of test dependency junit-platform-launcher to new version 1.10.2
- update javadoc parameters from privateKey to password in the factory classes

Version 8.5
-------------

ADDED:

- new factory method in factory extension class SecretKeyFactoryExtensions for create a SecretKey object

CHANGED:

- update of crypt-api dependency version to 8.6

Version 8.4
-------------

ADDED:

- new factory methods for generate shared secret
- new dependency 'org.junit.platform:junit-platform-launcher' for the next upgrade from gradle version

CHANGED:

- update gradle to new version 8.2.1
- update of crypt-api dependency version to 8.5
- update of test dependency junit-jupiter-* to new version 5.10.0-RC1

Version 8.3
-------------

ADDED:

- new module-info.java file that turns this library to a module
- new bean class for hold information of a certificate extension
- new factory class for create KeyPairGenerator objects
- new extension class ProviderExtensions for provide security provider information from the current jdk

CHANGED:

- update gradle to new version 8.2
- update of lombok dependency version to 1.18.28
- update of gradle-plugin dependency 'com.github.ben-manes.versions.gradle.plugin' to new version 0.47.0
- update of gradle-plugin dependency 'org.ajoberstar.grgit:grgit-gradle' to new version 5.2.0
- update of gradle-plugin dependency 'com.diffplug.spotless:spotless-plugin-gradle' to new minor version 6.19.0
- replaced obsolete package.html files with new package-info.java files
- update of crypt-api dependency version to 8.4
- update of dependency commons-io dependency version to 1.16.0
- update of dependency commons-codec dependency version to 2.13.0
- update of dependency guava version to new version 32.1.1-jre
- update of dependency file-worker to new version to 11.6
- update of dependency silly-strings to new version 8.2
- update of dependency silly-io to new version 2.2
- update of dependency silly-collection to new version to 21
- update of test dependency jobj-core to new version 7.1
- update of test dependency time-machine to new version to 2.5
- update of test dependency randomizer to new version 9
- update of test dependency checksum-up to new version 2.2
- update of test dependency test-object to new version 7.2
- update of test dependency junit-jupiter-* to new version 5.10.0-M1
- update of test dependency 'com.github.meanbeanlib:meanbean' to new version 3.0.0-M9

Version 8.2
-------------

ADDED:

- new extension class for transform key objects to KeyModel object and back
- new method in class PrivateKeyReader for read private keys from a given KeyModel object

Version 8.1
-------------

CHANGED:

- update of gradle-plugin dependency 'com.diffplug.spotless:spotless-plugin-gradle' to new minor version 6.10.0
- update of crypt-api dependency version to 8.3
- update of dependency file-worker to new version to 11.1
- update of dependency silly-collection to new version to 20
- update of test dependency test-object to new version 7.1
- update of test dependency jobj-core to new version 6.1
- update of test dependency checksum-up to new version 2.1

Version 8
-------------

ADDED:

- new unit test framework junit-jupiter-api(junit5)
- new extension class KeyExtensions for general operations of Key objects
- new method for transform a certificate to base64 string
- new method for transform a certificate to hexadecimal string
- new method for transform a pem string to a PemObject
- new method for transform a given PemObject to private key
- new method for transform a given PemObject to public key

CHANGED:

- update to jdk version 11
- update gradle to new version 7.5.1
- remove of unit test framework testng
- update of gradle-plugin dependency 'com.diffplug.spotless:spotless-plugin-gradle' to new minor version 6.9.1
- update of crypt-api dependency version to 8.2
- update of dependency file-worker to new version to 11
- update of dependency silly-collections to new version to 19
- update of test dependency time-machine to new version to 2.1
- update of test dependency test-object to new version 7
- update of test dependency checksum-up to new version to 2

Version 7.11.1
-------------

ADDED:

- gradle-plugin dependency of 'org.ajoberstar.grgit:grgit-gradle' in version 4.4.1 for create git release tags
- new methods for get a private key from a given file that automatically resolves the algorithm

CHANGED:

- update gradle to new version 7.3.3
- update of com.github.ben-manes.versions.gradle.plugin to new version 0.42.0
- update of test dependency jobj-core to new version 5.3
- update of test dependency testng to new version 7.5
- update of test dependency test-objects to new version 5.7
- update of test dependency silly-io to new version 1.7
- update of test dependency jobj-contract-verifier to new version 3.5
- update of test dependency randomizer to new version 8.5
- renamed package 'io.github.astrapi69.crypto.factories' to 'io.github.astrapi69.crypto.factory'
- update of dependency crypt-api to new version to 7.7

Version 7.11
-------------

ADDED:

- new github workflow 'Java CI with Gradle' for build and test on push and pull request

CHANGED:

- update of dependency crypt-api to the new version 7.7
- javadoc warnings resolved and imports organized

Note: this section was written after the fact. 7.11 was released and is on Maven Central, but the
changelog was never given an entry for it; the content above is reconstructed from the commits
between RELEASE-7.11-SNAPSHOT and RELEASE-7.11. The crypt-api 7.7 bullet also appears under 7.11.1
below, where it was recorded at the time - the commit is contained in both tags, but it shipped
first in 7.11. The older entry is left as it stands rather than rewritten.


Version 7.10
-------------

ADDED:

- new method in class PemObjectReader that transform a pem formatted key file to a PrivateKey object

CHANGED:

- update gradle to new version 7.3
- update of bcpkix-jdk15on dependency version to 1.70
- update of test dependency jobj-core to new version to 5
- replaced null returns with Optional.empty()

Version 7.9
-------------

ADDED:

- new method that transform a pem formatted key file to a String
- new model class for public and private keys
- improve gradle build performance by adding new gradle parameters for caching, parallel, configure on demand and file
  watch

CHANGED:

- update gradle to new version 7.3
- update of lombok dependency version to 1.18.22
- update of dependency guava version to new version 31.0.1-jre
- update of dependency file-worker to new version to 8.1
- update of dependency throw-able to new version to 1.7
- update of dependency silly-strings to new version to 8.1
- update of dependency silly-collections to new version to 18
- update of test dependency vintage-time to new version to 5.4
- removed deprecated class references
- removed unchecked class references

Version 7.8
-------------

ADDED:

- new dependency silly-collections in version 8.7
- new method for get the format of the key file
- new factory method for creation of pbe cipher
- new enum class PemType that holds the type names of PEM value entries
- new method for get the PemType from a given pem formatted key file
- new method for get the key object from the key file

CHANGED:

- update gradle to new version 7.2
- update of crypt-api dependency version to 7.6.1
- update of dependency file-worker to new version to 5.9
- changed all dependencies from groupid de.alpharogroup to new groupid io.github.astrapi69
- update gradle-plugin dependency of gradle.plugin.com.hierynomus.gradle.plugins:license-gradle-plugin to new version
  0.16.1
- update of dependency silly-strings to new version to 5.6
- update of dependency commons-io dependency version to 2.11.0
- update of test dependency silly-io to new version to 1.6
- update of test dependency test-objects to new version to 5.5
- update of test dependency jobj-core to new version to 3.9
- update of test dependency randomizer-core to new version to 8.3
- update of test dependency randomizer-data to new version to 8.3

Version 7.7
-------------

ADDED:

- new class AesRsaCryptModel for transfer of crypt data
- new factory methods for create symmetric keys

CHANGED:

- removed dependency com.rainerhahnekamp:sneakythrow
- update of dependency file-worker to new version to 5.8
- update of test dependency randomizer-core to new version to 8.2
- update of test dependency randomizer-data to new version to 8.2
- update of test dependency jobj-core to new version to 3.7
- update of test dependency vintage-time to new version to 5.3
- update of test dependency jobj-contract-verifier to new version to 3.4

Version 7.6
-------------

ADDED:

- new factory class CryptModelFactory for generate objects from class CryptModel
- new factory method in CryptModel with generic key argument
- new delegator methods for PublicKey in PublicKeyExtensions
- new delegator methods for PrivateKey in PrivateKeyExtensions
- new method that can get the private key from a password encrypted byte array
- new factory methods in CipherFactory for create a PBE Cipher object

CHANGED:

- update of gradle version to 6.9
- update of crypt-api dependency version to 7.5
- update of dependency commons-io dependency version to 2.10.0
- update of dependency guava version to 30.1.1-jre
- update of test dependency test-objects version to 5.4

Version 7.5
-------------

ADDED:

- added new factory class for generate pins from given dates and date patterns
- added new test dependency time-machine in version 1.2
- added new factory class for generate algorithm instances from given string

CHANGED:

- update of lombok dependency version to 1.18.20
- update of commons-lang3 dependency version to 3.12.0
- update of bcpkix-jdk15on dependency version to 1.69
- update of com.github.ben-manes.versions.gradle.plugin to new version 0.39.0
- changed to new package io.github.astrapi69

  Version 7.4

-------------

ADDED:

- added new factory method to KeyStoreFactory class
- new jar task for build manifest file
- added lombok dependency

CHANGED:

- update of gradle version to 6.7
- update of com.github.ben-manes.versions.gradle.plugin to new version 0.34.0

Version 7.3
-------------

ADDED:

- new build system gradle
- new decorator class for byte array object created

CHANGED:

- removed maven build system and all related files
- removed all lombok dependent imports

Version 7.2
-------------

ADDED:

- new generic class that holds a prefix and a suffix that can decorate an crypt object
- new decorator classes for character and string object created
- new FUNDING.yml file added for donations added

CHANGED:

- update of parent version to 5.3
- update of bouncycastle version to 1.64
- update of guava version to 28.1-jre
- extended CryptModel class with a List of decorators

Version 7.1
-------------

ADDED:

- new launch configuration for intellij created
- new restrictions for all operation rules added
- new unit tests for character operation rules created

Version 7
-------------

ADDED:

- this changelog file
- moved crypt-data to this project
