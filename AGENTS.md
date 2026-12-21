# AGENTS

A Java library that encrypts data for storage and derives identifiers from it. The README and `docs/` describe its behavior.

## Commands
- `./gradlew check`: tests, Checkstyle, Spotless and coverage, on JDK 25. Run it after each change.
- `./gradlew test -Pcrypto.testRuntimeJdkVersion=17`: the tests on the oldest supported Java (21 for
  `crypto-secret-service`).
- `./gradlew pitest`: mutation testing, with a 95 % threshold. Required in CI.
- `node scripts/known-answers.mjs > crypto-core/src/test/resources/known-answers.json`: computes the known answers again.

`crypto-secret-service` is only built when `leanish/secret-service` is checked out next to this repository.

## Conventions
- `crypto-core` targets Java 17 and `crypto-secret-service` Java 21. Build conventions come from
  `io.github.leanish.java-conventions`.
- `crypto-core` depends on Jackson and nothing else.
- Never change what version 1 of the format means: stored tokens and identifiers depend on it. The known answers don't change
  either; new ones can be added.
- Never compute a known answer with the library.
- Never put a key, a plaintext, a token or any other unchecked input in an exception, a log or a `toString`, and don't attach
  exceptions of the JDK's cryptography or the JSON parser as causes.
- Nothing public may let a caller choose a nonce.
- Tests use AssertJ and invented keys. Time in tests moves only when the test moves it.
- JSpecify and NullAway handle nullability; check nulls only where callers pass them in.

## Versions and releases
- Between releases `main` carries the next version with `-SNAPSHOT`, in the root `build.gradle.kts`. Only release and
  version-only PRs change it.
