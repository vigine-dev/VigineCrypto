Feature: Two programs speak over TLS

  @Req:REQ_CRYPTO_tls_001 @TC:CRYPTO_tls_0001
  Scenario: What one end writes the other reads, and nobody on the way does
    Given a certificate the library made for "localhost"
    And a server of the library with that certificate that gives a text back
    And somebody on the way between them who keeps all that passes
    When a client of the library that trusts it sends the text
    Then its text came back
    And nothing of the text stands in what passed

  @Req:REQ_CRYPTO_tls_002 @TC:CRYPTO_tls_0002
  Scenario: A client of the library speaks with a server of another make
    Given a certificate the library made for "localhost"
    And a server of Python with that certificate that speaks TLS 1.3 alone
    When a client of the library that trusts it sends the text
    Then its text came back

  @Req:REQ_CRYPTO_tls_002 @Req:REQ_CRYPTO_tls_003 @TC:CRYPTO_tls_0003
  Scenario: A client of another make takes the certificate of the library for its host and speaks with a server of the library
    Given a certificate the library made for "localhost"
    And a server of the library with that certificate that gives a text back
    When a client of Python that trusts it, for that host, and speaks TLS 1.3 alone connects
    Then its text came back

  @Req:REQ_CRYPTO_tls_004 @TC:CRYPTO_tls_0004
  Scenario: A client of the library refuses a server that speaks TLS 1.2 alone
    Given a certificate the library made for "localhost"
    And a server of Python with that certificate that speaks TLS 1.2 alone
    When a client of the library that trusts it connects
    Then the client refuses the connection

  @Req:REQ_CRYPTO_tls_004 @TC:CRYPTO_tls_0005
  Scenario: A server of the library refuses a client that speaks TLS 1.2 alone
    Given a certificate the library made for "localhost"
    And a server of the library with that certificate
    When a client of Python that trusts it, for that host, and speaks TLS 1.2 alone connects
    Then the client refuses the connection
    And the server refuses the connection

  @Req:REQ_CRYPTO_tls_005 @TC:CRYPTO_tls_0006
  Scenario: A client is told what to trust by a file of roots
    Given a certificate the library made for "localhost"
    And a server of the library with that certificate that gives a text back
    When a client of the library that trusts the file of that certificate as its roots connects
    Then its text came back

  @Req:REQ_CRYPTO_tls_005 @Req:REQ_CRYPTO_tls_011 @TC:CRYPTO_tls_0007
  Scenario Outline: A client that trusts <what> refuses the server and sends it nothing
    Given a certificate the library made for "localhost"
    And another certificate the library made for the same host
    And a file that is no certificate
    And a server of the library with that certificate
    When a client of the library that trusts <what> connects
    Then the client refuses the connection, for "<why>"
    And the server has read nothing

    Examples:
      | what                                           | why                                         |
      | the other certificate                          | certificate verification failed             |
      | the file of the other certificate as its roots | certificate verification failed             |
      | the roots of the system                        | certificate verification failed             |
      | a file that is no certificate                  | the pinned certificate could not be parsed  |
      | a file of roots that is not there              | trusted roots file                          |

  @Req:REQ_CRYPTO_tls_006 @TC:CRYPTO_tls_0008
  Scenario: A client refuses a server that is not the host it asked for
    Given a certificate the library made for "localhost"
    And a server of the library with that certificate
    When a client of the library that trusts it asks for the host "vigine.example"
    Then the client refuses the connection, for "certificate verification failed"
    And the server has read nothing

  @Req:REQ_CRYPTO_tls_006 @TC:CRYPTO_tls_0009
  Scenario: A client that asks for no host refuses every server
    Given a certificate the library made for "localhost"
    And a server of the library with that certificate
    When a client of the library that trusts it asks for no host
    Then the client refuses the connection
    And the server has read nothing

  @Req:REQ_CRYPTO_tls_007 @TC:CRYPTO_tls_0010
  Scenario: A server with the key of another certificate refuses every client
    Given a certificate the library made for "localhost"
    And another certificate the library made for the same host
    And a server of the library with that certificate and the key of the other
    When a client of the library that trusts it connects
    Then the client refuses the connection
    And the server refuses the connection

  @Req:REQ_CRYPTO_tls_008 @TC:CRYPTO_tls_0011
  Scenario: A client that asks for no host says why it refuses
    Given a certificate the library made for "localhost"
    And a server of the library with that certificate
    When a client of the library that trusts it asks for no host
    Then the client says why

  @Req:REQ_CRYPTO_tls_008 @TC:CRYPTO_tls_0012
  Scenario: A server with the key of another certificate says why it refuses
    Given a certificate the library made for "localhost"
    And another certificate the library made for the same host
    And a server of the library with that certificate and the key of the other
    When a client of the library that trusts it connects
    Then the server says why

  @Req:REQ_CRYPTO_tls_009 @TC:CRYPTO_tls_0013
  Scenario: A write to an end that has closed fails and does not end the program
    Given a certificate the library made for "localhost"
    And a server of the library with that certificate that closes after the handshake
    When a client of the library connects, the server closes, and the client writes on
    Then a write of the client fails, and the client lives on

  @Req:REQ_CRYPTO_tls_009 @TC:CRYPTO_tls_0014
  Scenario: A farewell to an end that has closed does not end the program
    Given a certificate the library made for "localhost"
    And a server of the library with that certificate that closes after the handshake
    When a client of the library connects, the server closes, and the client says farewell
    Then the client lives on

  @Req:REQ_CRYPTO_tls_009 @TC:CRYPTO_tls_0017
  Scenario: A server that is gone before the handshake does not end the client
    Given a certificate the library made for "localhost"
    And a server that breaks each connection off at once
    When a client of the library that trusts it connects
    Then the client says why

  @Req:REQ_CRYPTO_tls_008 @TC:CRYPTO_tls_0016
  Scenario: A server whose client is gone before the handshake says why
    Given a certificate the library made for "localhost"
    And a server of the library with that certificate that closes after the handshake
    When a client connects and breaks the connection off at once
    Then the server says why

  @Req:REQ_CRYPTO_tls_010 @TC:CRYPTO_tls_0015
  Scenario: The root certificates of the system are found
    When the library counts the root certificates of the system
    Then there is at least one
