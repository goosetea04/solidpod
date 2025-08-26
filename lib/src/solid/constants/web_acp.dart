/// Constants defined in the Access Control Policies (ACP) specification.
/// https://solid.github.io/authorization-panel/acp-specification/
///
/// Copyright (C) 2025, Software Innovation Institute, ANU.
///
/// Licensed under the MIT License (the "License").
///
/// License: https://choosealicense.com/licenses/mit/.
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy
/// of this software and associated documentation files (the "Software"), to deal
/// in the Software without restriction, including without limitation the rights
/// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
/// copies of the Software, and to permit persons to whom the Software is
/// furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in
/// all copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
/// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
/// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
/// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
/// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
/// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
/// SOFTWARE.
///
/// Authors: Gusti Rais

library;

import 'package:rdflib/rdflib.dart' show Namespace, URIRef;

import 'package:solidpod/src/solid/constants/common.dart'
    show rdf, acl, foaf;
import 'package:solidpod/src/solid/constants/schema.dart'
    show NS, acpNS, termsNS, solidTermsNS, appsTerms;
import 'package:solidpod/src/solid/utils/rdf.dart';

/// Namespace of the file itself
final NS thisFile = (prefix: '', ns: Namespace(ns: '#'));

/// URI of the directory itself
final thisDir = URIRef('./');

/// Namespaces to bind
final bindAcpNamespaces = {
  thisFile.prefix: thisFile.ns,
  acpNS.prefix: acpNS.ns,
  solidTermsNS.prefix: solidTermsNS.ns,
  termsNS.prefix: termsNS.ns,
};

/// ---------------------------------------------------------------------------
/// Predicates for Access Control Policies
/// ---------------------------------------------------------------------------

enum AcpPredicate {
  acpAccessControl('AccessControl'),
  acpAccessControlResource('AccessControlResource'),
  acpPolicy('Policy'),
  accessControl('accessControl'),
  accessControls('accessControls'),
  apply('apply'),
  grant('grant'),
  deny('deny'),
  allOf('allOf'),
  anyOf('anyOf'),
  noneOf('noneOf'),
  agent('agent'),
  agentGroup('agentGroup'),
  agentClass('agentClass'),
  client('client'),
  issuer('issuer'),
  vc('vc');

  /// Constructor
  const AcpPredicate(this._value);

  /// String value of the predicate
  final String _value;

  /// Return the URIRef of predicate
  URIRef get uriRef => URIRef('${acpNS.ns}$_value');

  /// Return the string of predicate
  String get value => '${acpNS.ns}$_value';
}

/// ---------------------------------------------------------------------------
/// Access Modes (same as ACL, but now used inside Policies)
/// ---------------------------------------------------------------------------

enum AccessMode {
  /// Read access
  read('Read', '''

    **Read:** Permission to read the resource.

    '''),

  /// Write access
  write('Write', '''

    **Write:** Permission to add, modify, or delete content.

    '''),

  /// Append data (subset of write)
  append('Append', '''

    **Append:** Permission to add content but not remove or modify it.

    '''),

  /// Control access (manage ACP / ACR of the resource)
  control('Control', '''

    **Control:** Permission to change the Access Control Resource
    and the policies linked to this resource.

    ''');

  /// Constructor
  const AccessMode(this._value, this._description);

  /// String value of the access type
  final String _value;

  /// Human-readable description
  final String _description;

  /// Return the URIRef
  URIRef get uriRef => URIRef('$acl$_value');

  /// Return the mode
  String get mode => _value;

  /// Return the description
  String get description => _description;
}

AccessMode getAccessMode(String mode) {
  switch (mode.toLowerCase()) {
    case 'read':
      return AccessMode.read;
    case 'write':
      return AccessMode.write;
    case 'append':
      return AccessMode.append;
    case 'control':
      return AccessMode.control;
    default:
      throw Exception('Invalid access mode: $mode');
  }
}

/// ---------------------------------------------------------------------------
/// Recipient Types (ACP expands beyond ACL by adding client, issuer, vc)
/// ---------------------------------------------------------------------------

enum RecipientType {
  /// Public
  public('Public'),

  /// Authenticated users
  authUser('Authenticated Users'),

  /// Individual WebID
  individual('Individual'),

  /// Group of WebIDs
  group('Group'),

  /// Client application
  client('Client'),

  /// Issuer of identity / tokens
  issuer('Issuer'),

  /// Verifiable credential type
  vc('Verifiable Credential'),

  /// None
  none('');

  const RecipientType(this._value);

  final String _value;

  String get type => _value;
}

/// ---------------------------------------------------------------------------
/// Turtle Generators for ACP
/// ---------------------------------------------------------------------------

/// Generate a Policy in Turtle
Future<String> genPolicyTTLStr({
  required String policyUri,
  required List<AccessMode> grants,
  List<AccessMode>? denies,
  List<RecipientType>? recipients,
}) async {
  var triples = <URIRef, Map<URIRef, dynamic>>{
    URIRef(policyUri): {
      URIRef('${rdf}type'): {URIRef('${acpNS.ns}Policy')},
      if (grants.isNotEmpty)
        AcpPredicate.grant.uriRef: {for (var m in grants) m.uriRef},
      if (denies != null && denies.isNotEmpty)
        AcpPredicate.deny.uriRef: {for (var m in denies) m.uriRef},
    },
  };

  // Add recipients (basic example: could be extended for agent, group, vc, etc.)
  if (recipients != null) {
    for (var recipient in recipients) {
      switch (recipient) {
        case RecipientType.public:
          triples[URIRef(policyUri)]![AcpPredicate.agentClass.uriRef] =
              {URIRef('${foaf}Agent')};
          break;
        case RecipientType.authUser:
          triples[URIRef(policyUri)]![AcpPredicate.agentClass.uriRef] =
              {URIRef('${acl}AuthenticatedAgent')};
          break;
        default:
          break;
      }
    }
  }

  return tripleMapToTurtle(triples, bindNamespaces: bindAcpNamespaces);
}

/// Generate an Access Control Resource in Turtle
Future<String> genAcrTTLStr({
  required String acrUri,
  required String resourceUri,
  required List<String> policyUris,
}) async {
  var triples = <URIRef, Map<URIRef, dynamic>>{
    URIRef(acrUri): {
      URIRef('${rdf}type'): {URIRef('${acpNS.ns}AccessControlResource')},
      AcpPredicate.accessControl.uriRef: {URIRef(resourceUri)},
      AcpPredicate.accessControls.uriRef: {
        for (var p in policyUris) URIRef(p),
      },
    },
  };

  return tripleMapToTurtle(triples, bindNamespaces: bindAcpNamespaces);
}