# pinned on purpose with := (not ?=): the shell's JAVA_HOME (e.g. sdkman's "current") may point at
# an older JDK, and this project's toolchain is JDK 25 (gradle.properties projectSourceCompatibility)
# Where the pinned JDK is not installed - a cloud container, another machine - the environment's
# JAVA_HOME is taken instead of a path that does not exist there, as in mystic-crypt-ui#333
# Which JDK that is, .sdkmanrc says - the one `sdk env` sets the shell to - and nothing here
# repeats its version
PINNED_JAVA_HOME := $(HOME)/.sdkman/candidates/java/$(shell sed -n 's/^java=//p' .sdkmanrc)
JAVA_HOME := $(if $(wildcard $(PINNED_JAVA_HOME)),$(PINNED_JAVA_HOME),$(JAVA_HOME))

# every target goes through this, so the JDK pin lives in one place
GRADLE := JAVA_HOME=$(JAVA_HOME) ./gradlew

.DEFAULT_GOAL := help

.PHONY: help build build-fast test clean spotless spotless-java spotless-misc pitest \
	jacoco-report jar javadoc dependencies dependency-updates version-catalog-format \
	version-catalog-update publish-local publish-central tag-release install-hooks

help:
	@echo "crypt-data - make targets"
	@echo ""
	@echo "  build                   clean build: tests, Jacoco, Spotless check and the API check (the everyday gate)"
	@echo "  build-fast              assemble without running tests"
	@echo "  test                    tests only"
	@echo "  clean                   remove build output"
	@echo ""
	@echo "  spotless                format and apply license headers (run before committing)"
	@echo "  spotless-java           Java sources only"
	@echo "  spotless-misc           everything else"
	@echo ""
	@echo "  pitest                  PIT mutation testing (CI runs it after every build)"
	@echo "  jacoco-report           write the coverage report"
	@echo ""
	@echo "  jar                     the library jar"
	@echo "  javadoc                 the javadoc"
	@echo "  dependencies            print the dependency tree"
	@echo "  dependency-updates      report newer versions of dependencies and plugins"
	@echo "  version-catalog-format  sort and format gradle/libs.versions.toml"
	@echo "  version-catalog-update  write the newer versions into the catalog"
	@echo ""
	@echo "  publish-local           install into the local Maven repository"
	@echo "  publish-central         upload to Maven Central (needs CONFIRM=yes)"
	@echo "  tag-release             PUBLISHES: the RELEASE tag triggers publish.yml (needs CONFIRM=yes)"
	@echo ""
	@echo "  install-hooks           point git at .githooks (once per clone or worktree)"

build:
	$(GRADLE) clean build

build-fast:
	$(GRADLE) assemble -x test

test:
	$(GRADLE) test

clean:
	$(GRADLE) clean

spotless:
	$(GRADLE) spotlessApply

spotless-java:
	$(GRADLE) spotlessJavaApply

spotless-misc:
	$(GRADLE) spotlessMiscApply

# --rerun-tasks --no-build-cache because a cached PIT run reports success in milliseconds without
# producing numbers
pitest:
	$(GRADLE) pitest --rerun-tasks --no-build-cache

jacoco-report:
	$(GRADLE) jacocoTestReport

jar:
	$(GRADLE) jar

javadoc:
	$(GRADLE) javadoc

dependencies:
	$(GRADLE) dependencies

dependency-updates:
	$(GRADLE) dependencyUpdates

version-catalog-format:
	$(GRADLE) versionCatalogFormat

version-catalog-update:
	$(GRADLE) versionCatalogUpdate

publish-local:
	$(GRADLE) publishToMavenLocal

# publishingType is USER_MANAGED, so this uploads a bundle that still waits for a click in the
# Portal. That is a net, not a permission: a published version can never be replaced.
publish-central:
	@test "$(CONFIRM)" = "yes" || { \
		echo "publish-central uploads to Maven Central. Re-run with CONFIRM=yes if that is intended."; \
		exit 1; }
	$(GRADLE) nmcpPublishAllPublicationsToCentralPortal

# Tagging is publishing: .github/workflows/publish.yml triggers on 'RELEASE-*' tag pushes. Decide
# whether to upload BEFORE the tag, not after it.
tag-release:
	@test "$(CONFIRM)" = "yes" || { \
		echo "tag-release creates a RELEASE tag, and pushing it triggers publish.yml, which uploads"; \
		echo "to Maven Central. Re-run with CONFIRM=yes if that is intended."; \
		exit 1; }
	$(GRADLE) tagRelease

install-hooks:
	git config core.hooksPath .githooks
	@echo "git hooks: .githooks"
