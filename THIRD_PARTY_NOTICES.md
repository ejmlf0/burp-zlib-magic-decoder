# 서드파티 고지 (Third-Party Notices)

이 저장소의 자체 코드는 MIT 라이선스입니다([LICENSE](LICENSE)). 배포하는 JAR에는 자체 코드만 들어 있습니다.

## 저장소에 포함된 것

| 파일 | 출처 | 라이선스 |
|---|---|---|
| `gradlew`, `gradlew.bat`, `gradle/wrapper/gradle-wrapper.jar` | [Gradle Wrapper](https://github.com/gradle/gradle) | Apache-2.0 (원문은 `gradle-wrapper.jar` 안의 `META-INF/LICENSE`) |

## 빌드하거나 테스트할 때 내려받는 것

저장소와 JAR에는 들어 있지 않습니다.

| 구성요소 | 라이선스 | 쓰는 방식 |
|---|---|---|
| [Montoya API](https://github.com/PortSwigger/burp-extensions-montoya-api) | PortSwigger의 자체 라이선스 | 컴파일에만 쓰고, 실행할 때는 Burp가 제공 |
| [JUnit 5](https://github.com/junit-team/junit-framework) | EPL-2.0 | 테스트 |
| [Jython 2.7.4](https://www.jython.org/) | PSF-2.0 등 | 1.x(legacy) 테스트 |
