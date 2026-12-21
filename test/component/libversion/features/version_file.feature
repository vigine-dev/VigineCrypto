Feature: The library carries its version in the VERSION file

  @Req:REQ_CRYPTO_version_001 @Req:REQ_CRYPTO_version_002 @TC:CRYPTO_libversion_0001
  Scenario Outline: The VERSION file in both forms
    Given the VERSION file holds "<text>"
    When the library's reader reads the file
    Then the library reads the version "<released>" and the counters "<dev>"

    Examples:
      | text            | released | dev   |
      | 0.4.0           | 0.4.0    | 0.0.0 |
      | 0.4.0.dev-1.2.3 | 0.4.0    | 1.2.3 |
      | 0.4.0.dev-0.7.0 | 0.4.0    | 0.7.0 |

  @Req:REQ_CRYPTO_version_003 @TC:CRYPTO_libversion_0002
  Scenario Outline: A VERSION file of neither form stops the configure
    Given the VERSION file holds "<text>"
    When the library's reader reads the file
    Then the reader stops and its message names "<text>"

    Examples:
      | text            |
      | 0.4.dev-1       |
      | 0.4.0.dev-1.2   |
      | 0.4.0.dev-a.b.c |
      | 0.4.0-dev-1.2.3 |
      | 0.4.0.1.2.3     |

  @Req:REQ_CRYPTO_version_002 @TC:CRYPTO_libversion_0003
  Scenario: The version of the project and of the package come from the file
    Then the library's version is taken from the reader before the project is declared
    And the library's package version is the version of the project, not a number written in the file
