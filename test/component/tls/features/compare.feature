Feature: Two secrets are compared without telling where they differ

  @Req:REQ_CRYPTO_compare_001 @TC:CRYPTO_compare_0001
  Scenario Outline: "<left>" and "<right>" are <what>
    When "<left>" is compared with "<right>"
    Then they are <what>

    Examples:
      | left   | right   | what      |
      | secret | secret  | equal     |
      | secret | Secret  | different |
      | secret | secreT  | different |
      | secret | secret1 | different |
      | secret |         | different |
      |        |         | equal     |

  @Req:REQ_CRYPTO_compare_002 @TC:CRYPTO_compare_0002
  Scenario: The time of a compare does not tell where the difference is
    When blocks of a megabyte are compared: different in the first byte, different in the last, and equal
    Then each compare takes the same time, or half as much again at the most
