<div style="text-align: center">

[![Java CI with Gradle](https://github.com/astrapi69/crypt-data/actions/workflows/gradle.yml/badge.svg)](https://github.com/astrapi69/crypt-data/actions/workflows/gradle.yml)
[![Coverage Status](https://codecov.io/gh/astrapi69/crypt-data/branch/develop/graph/badge.svg)](https://codecov.io/gh/astrapi69/crypt-data)
[![Mutation Coverage](https://img.shields.io/badge/mutation%20coverage-100%25-brightgreen)](https://pitest.org/)
![Tested Use Cases](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/astrapi69/69b2e93dd826ce43cc3f02433a465ae3/raw/crypt-data-test-cases.json)
[![Open Issues](https://img.shields.io/github/issues/astrapi69/crypt-data.svg?style=flat)](https://github.com/astrapi69/crypt-data/issues)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.astrapi69/crypt-data.svg?label=Maven%20Central)](https://central.sonatype.com/artifact/io.github.astrapi69/crypt-data)
[![Javadocs](http://www.javadoc.io/badge/io.github.astrapi69/crypt-data.svg)](http://www.javadoc.io/doc/io.github.astrapi69/crypt-data)
[![MIT License](http://img.shields.io/badge/license-MIT-brightgreen.svg?style=flat)](http://opensource.org/licenses/MIT)
[![Donate](https://img.shields.io/badge/donate-PayPal-ff2244.svg)](https://www.paypal.com/cgi-bin/webscr?cmd=_s-xclick&hosted_button_id=GVBTWLRAZ7HB8)
[![Hits Of Code](https://hitsofcode.com/github/astrapi69/crypt-data?branch=develop)](https://hitsofcode.com/github/astrapi69/crypt-data/view?branch=develop)

</div>

# Overview

The crypt-data library is a utility library designed to provide data beans, writers, and readers for encryption and
decryption processes.

> Please support this project by simply putting a Github <!-- Place this tag where you want the button to render. -->
<a class="github-button" href="https://github.com/astrapi69/crypt-data" data-icon="octicon-star" aria-label="Star astrapi69/crypt-data on GitHub">Star</a>
>
> Share this library with friends on Twitter and everywhere else you can
>
> If you love this project [![donation](https://img.shields.io/badge/donate-PayPal-ff2244.svg)](https://www.paypal.com/cgi-bin/webscr?cmd=_s-xclick&hosted_button_id=GVBTWLRAZ7HB8)

## Note

No animals were harmed in the making of this library.

## License

The source code comes under the liberal MIT License, making crypt-data great for all types of applications.

## Import dependencies to your project

<details>
  <summary>gradle (click to expand)</summary>

## gradle dependency

Replace the variable ${latestVersion} with the current latest
version: [![Maven Central](https://img.shields.io/maven-central/v/io.github.astrapi69/crypt-data.svg?label=Maven%20Central)](https://central.sonatype.com/artifact/io.github.astrapi69/crypt-data)

You can first define the version in the ext section and add than the following gradle dependency to
your project `build.gradle` if you want to import the core functionality of crypt-data:

define version in file gradle.properties

```
cryptDataVersion=${latestVersion}
```

or in build.gradle ext area

```
    cryptDataVersion = '${latestVersion}'
}
```

and then add the dependency to the dependencies area

```
implementation("io.github.astrapi69:crypt-data:$cryptDataVersion")
```

# with new libs.versions.toml file

If you use the new libs.versions.toml file for new automatic catalog versions update

```
[versions]
crypt-data-version= "${latestVersion}"

[libraries]
crypt-data = { module = "io.github.astrapi69:crypt-data", version.ref = "crypt-data-version" }
```

then add the dependency to the dependencies area

```
    implementation libs.crypt.data
```

</details>

<details>
  <summary>Maven (click to expand)</summary>

## Maven dependency

The library is on Maven Central. Check out [Maven Central](https://central.sonatype.com/artifact/io.github.astrapi69/crypt-data) for the latest release.

Add the following maven dependency to your project `pom.xml` if you want to import the core
functionality of crypt-data:

Then you can add the dependency to your dependencies:

    <properties>
        ...

```xml
        <!-- crypt-data version -->
<crypt-data.version>${latestVersion}</crypt-data.version>
```

        ...
    </properties>
        ...
        <dependencies>
        ...

```xml
            <!-- crypt-data dependency -->
<dependency>
    <groupId>io.github.astrapi69</groupId>
    <artifactId>crypt-data</artifactId>
    <version>${crypt-data.version}</version>
</dependency>
```

        ...
        </dependencies>

</details>


<details>
  <summary>Snapshots (click to expand)</summary>

## Snapshots

[![Snapshot](https://img.shields.io/badge/dynamic/xml?url=https://central.sonatype.com/repository/maven-snapshots/io/github/astrapi69/crypt-data/maven-metadata.xml&label=snapshot&color=red&query=.//versioning/latest)](https://central.sonatype.com/repository/maven-snapshots/io/github/astrapi69/crypt-data/maven-metadata.xml)

This section describes how to import snapshot versions into your project.
Add the following code snippet to your gradle file in the repositories section:

```
repositories {
   //...
```

```groovy
    maven {
    name "Central Portal Snapshots"
    url "https://central.sonatype.com/repository/maven-snapshots/"
    mavenContent {
        snapshotsOnly()
    }
}
```

```
}
```

</details>

## Support this project

If crypt-data is useful to you, a star on [GitHub](https://github.com/astrapi69/crypt-data) helps others find it.
Sharing it or reporting a bug helps just as much.

If you would like to contribute financially, the channels are on the repository's Sponsor button, which
reads [.github/FUNDING.yml](.github/FUNDING.yml): GitHub Sponsors, Liberapay, Ko-fi and PayPal.

## Semantic Versioning

The versions of crypt-data are maintained with the Semantic Versioning guidelines.

Release version numbers will be incremented in the following format:

`<major>.<minor>.<patch>`

For detailed information on versioning you can visit
the [wiki page](https://github.com/lightblueseas/mvn-parent-projects/wiki/Semantic-Versioning).

## Verifying the release signatures

The releases on Maven Central are signed with the OpenPGP key

```text
5B2F A6B1 1E29 8BC0 9287  F423 D8C4 0351 8C49 CA75
```

Releases after 13.1 are signed by its signing subkey

```text
6D67 F844 2A6F CC96 BD7C  1B5E 9FCF 7C97 10E2 BD8D
```

valid until 2028-10-09; 13.1 and earlier were signed by the primary key itself. The key, with the subkey, is on keyserver.ubuntu.com and keys.openpgp.org.

To check a download, fetch the key once, then verify the signature that lies next to each file on
Maven Central:

```sh
gpg --keyserver hkps://keys.openpgp.org --recv-keys 5B2FA6B11E298BC09287F423D8C403518C49CA75
gpg --verify crypt-data-13.1.jar.asc crypt-data-13.1.jar
```

gpg answers `Good signature` and prints the `Primary key fingerprint`, for a release signed by the
subkey also the `Subkey fingerprint`. Both have to be the ones above. The warning that the key "is
not certified with a trusted signature" only says that you have not marked the key as trusted in your
own keyring; the fingerprints are what to compare.

## Releasing

What a release consists of, in the order it is run (astrapi69/crypt-data#87):

1. **One pull request** from a `release/X.Y` branch into `develop` with the CHANGELOG entry and
   `projectVersion` without `-SNAPSHOT`
   (`docs: changelog for X.Y, and the version that carries it`), the full build green on it. While
   it is open, the `release-freeze` check holds every other pull request into `develop`. A patch
   release is cut on a `hotfix/X.Y.Z` branch from the release it patches: its fixes and its
   `release/X.Y.Z` pull request go into that branch, which the freeze does not cover, and the
   branch is merged into `develop` once the release is tagged. For the fix of a security advisory
   that is not published yet, the entry carries one neutral SECURITY line and nothing else: no
   advisory id and no description of the defect or of its fix, for example "Fixes a security
   issue; its advisory follows once this release is on Maven Central." The id and the description
   appear first in the advisory itself (step 4).
2. **Tag the merge commit** with `./gradlew tagRelease`, which names it `RELEASE-X.Y`, and push the
   tag. The publish workflow uploads to the Central Portal, where the maintainer releases it. A
   pushed tag is never moved or deleted; a failed run is fixed on the branch and re-run.
3. **Verify on Central**, with the artifacts downloaded inside the command that checks them: the
   jar, pom, `.module`, `-sources.jar`, `-javadoc.jar`, and `gpg --verify` on the `.asc`, as in
   "Verifying the release signatures" above.
4. **GitHub release** from the CHANGELOG entry, created as a draft and published only once every
   run of the tagged commit is green. Where the release carries a security fix, its advisory is
   published first, as soon as the artifacts are verified on Central. Only then does the text of
   the GitHub release name the advisory's id and the draft get published, and a pull request of
   its own against `develop` adds that id to the neutral line of the CHANGELOG and changes nothing
   else: the description stays in the advisory.
5. **`master` follows the release**: a fast-forward where `master` is an ancestor of the tag
   (`git push origin "RELEASE-X.Y^{commit}:master"`), otherwise a merge of the tag on `master`
   (`git merge --no-ff "RELEASE-X.Y^{commit}"`), never a force push. Afterwards
   `git diff RELEASE-X.Y master` is empty - `master` is always the latest release, nothing else.
6. **Open the next cycle**: `projectVersion` to the next `-SNAPSHOT`, and `apiBaselineVersion` to the
   release just made, so the compatibility gate compares against what is actually out.
7. **Bump drafts in the consumers**: in every repository of the family that declares crypt-data, a
   draft pull request that raises it to the release and shows the build before and after it, so
   that a break shows the day the release appears. A patch or minor release is taken over like any
   other dependency update; a new major gets a change of its own, with migration notes.

`./gradlew build` runs `apiCompatibility` as part of `check`: it compares the public API with
release `apiBaselineVersion` from Maven Central and, within the same major version, fails on a
binary or source incompatible change unless a documented entry (element, reason, issue) in
`gradle/api-compatibility-exclusions.gradle` accepts it; a higher major only reports it.

**A security fix on its way to a release.** Until its advisory is published, nothing public says
that a change is the fix of an advisory, or describes the defect: not the branch name, not the
commit message, not the title or the body of the pull request, not the name or the messages of a
test, not a test plan and not the CHANGELOG beyond the neutral line of step 1 (rules AG-032 and
AG-117 of the
[rules this family is developed by](https://github.com/astrapi69/astrapi69/blob/main/rules/core/security.md)).
This holds whoever found the defect, the maintainer included ([SECURITY.md](SECURITY.md)). A fix
made in an advisory's private fork reaches a public branch as one squash commit with a neutral
message, because the commits of a pull request stay readable after it is merged. It reaches only
the branch of its release (`release/X.Y`, or `hotfix/X.Y.Z` for a patch release), shortly before
the tag, and not `develop` ahead of the release: its code shows the defect to anyone who reads the
diff. mystic-crypt, which releases the same way, is why this is written down: the pull request of
its 13.11.1 fix and its CHANGELOG entry described the fix about two hours before the advisory was
published (astrapi69/mystic-crypt#337).

## What can i do to support this project

You can donate or contribute solve issues or pull request. Every support are welcome.

## Want to Help and improve it? ###

The source code for crypt-data are on GitHub. Please feel free to fork and send pull requests!

Create your own fork of [astrapi69/crypt-data/fork](https://github.com/astrapi69/crypt-data/fork)

To share your changes, [submit a pull request](https://github.com/astrapi69/crypt-data/pull/new/develop).

Don't forget to add new unit tests on your changes. The testing strategy shared across
`crypt-api`, `crypt-data` and `mystic-crypt` - test layers, current coverage and mutation numbers,
the independent verification loop behind them and the conventions for a good test here - is
documented in
[mystic-crypt/docs/TESTING.md](https://github.com/astrapi69/mystic-crypt/blob/develop/docs/TESTING.md).

## Contributing

Contributions are welcome! Please feel free to submit a pull request or open an issue if you have any suggestions or
improvements.

## Contacting the Developers

Do not hesitate to contact the crypt-data developers with your questions, concerns, comments, bug reports, or
feature requests.

- Feature requests, questions and bug reports can be reported at
  the [issues page](https://github.com/astrapi69/crypt-data/issues).

## Credits

|                                                                                                **Maven Central**                                                                                                 |
|:------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------:|
| [![Maven Central](https://img.shields.io/maven-central/v/io.github.astrapi69/crypt-data?style=for-the-badge)](https://central.sonatype.com/artifact/io.github.astrapi69/crypt-data) |
|                                            Special thanks to [sonatype repository](https://www.sonatype.com) for providing a free maven repository service for open source projects                                            |
|                                                                                                       <img width=1000/>                                                                                                        |

|                                                               **codecov.io**                                                                |
|:-------------------------------------------------------------------------------------------------------------------------------------------:|
| [![Coverage Status](https://codecov.io/gh/astrapi69/crypt-data/branch/develop/graph/badge.svg)](https://codecov.io/gh/astrapi69/crypt-data) |
|               Special thanks to [codecov.io](https://codecov.io) for providing a free code coverage for open source projects                |
|                                                              <img width=1000/>                                                              |

|                                                             **javadoc.io**                                                              |
|:---------------------------------------------------------------------------------------------------------------------------------------:|
| [![Javadocs](http://www.javadoc.io/badge/io.github.astrapi69/crypt-data.svg)](http://www.javadoc.io/doc/io.github.astrapi69/crypt-data) |
|        Special thanks to [javadoc.io](http://www.javadoc.io) for providing a free javadoc documentation for open source projects        |
|                                                            <img width=1000/>                                                            |

## Git hooks

The repository's git hook lives in `.githooks`: `pre-commit`, which refuses a commit whose files Spotless would
format. Activate them once per clone or worktree:

```bash
git config core.hooksPath .githooks
```
