Feature: What comes from the other end is judged before it is used

  @Req:REQ_CRYPTO_values_002 @TC:CRYPTO_values_0007
  Scenario Outline: A key that leads every secret to the same place is refused: <which>
    When a secret is agreed with somebody whose key is "<key>"
    Then no secret is agreed

    Examples:
      | which                 | key                                                              |
      | zero                  | 00*32                                                            |
      | one                   | 01 00*31                                                         |
      | a point of order 8    | e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800 |
      | the other of order 8  | 5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157 |
      | one below the field   | ec ff*30 7f                                                      |
      | the size of the field | ed ff*30 7f                                                      |

  @Req:REQ_CRYPTO_values_003 @TC:CRYPTO_values_0008
  Scenario Outline: A pairing refuses <what>
    When the side A of a pairing gets <share> from the other side
    Then the pairing gives no key

    Examples:
      | what                       | share                        |
      | its own share sent back    | its own share                |
      | what is no point           | the share "04 01*64"         |
      | the point at infinity      | the share "00"               |
      | a share cut short          | the share "04 01*63"         |
      | nothing but zeros          | the share "00*65"            |

  @Req:REQ_CRYPTO_values_004 @TC:CRYPTO_values_0009
  Scenario Outline: A pairing does not begin with a password that is <what>
    When a pairing is begun with the password "<password>"
    Then the pairing does not begin

    Examples:
      | what                  | password                                                         |
      | zero                  | 00*32                                                            |
      | the size of the group | ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551 |

  @Req:REQ_CRYPTO_values_005 @TC:CRYPTO_values_0010
  Scenario: What is no key of ML-KEM gets no secret
    When a secret is made for somebody whose post-quantum key is all "ff"
    Then no secret is made

  @Req:REQ_CRYPTO_values_006 @TC:CRYPTO_values_0011
  Scenario Outline: Machines that mean another <what> do not pair
    Given one machine is A of a pairing for "machines" by the code "314159", A named "lamp" and B named "shelf"
    When another machine is B of a pairing for "<purpose>" by the code "<code>", A named "<first>" and B named "<second>"
    Then neither takes the confirmation of the other, and their keys differ

    Examples:
      | what       | purpose  | code   | first | second |
      | purpose    | accounts | 314159 | lamp  | shelf  |
      | code       | machines | 314158 | lamp  | shelf  |
      | name of A  | machines | 314159 | chair | shelf  |
      | name of B  | machines | 314159 | lamp  | chair  |

  @Req:REQ_CRYPTO_values_006 @TC:CRYPTO_values_0012
  Scenario: Machines that mean the same pair
    Given one machine is A of a pairing for "machines" by the code "314159", A named "lamp" and B named "shelf"
    When another machine is B of a pairing for "machines" by the code "314159", A named "lamp" and B named "shelf"
    Then each has the key and the confirmations of the other

  @Req:REQ_CRYPTO_values_007 @TC:CRYPTO_values_0013
  Scenario Outline: What was changed on its way opens to another secret, and nobody is told: <changed>
    When a secret is carried by ML-KEM, <changed> of what is sent changed
    Then it opens to <which>

    Examples:
      | changed       | which                        |
      | nothing       | the secret that was sent     |
      | the byte 0    | another secret of 32 bytes   |
      | the byte 1087 | another secret of 32 bytes   |
