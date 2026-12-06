// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// Serializer matching monocles `Element.toString()` / `Tag` / `XmlHelper`
// byte for byte (up to attribute order, which monocles leaves to a
// Hashtable). The SCE `<rpad>` length is computed from this output, so its
// size class only matches monocles if the serialization does.

import 'package:xml/xml.dart';

/// Serialize [element] the way monocles' `Element.toString()` does:
/// childless elements are self-closed, each element writes only its own
/// attributes (no namespace inheritance), comments and processing
/// instructions are dropped.
String omemo2SerializeElement(XmlElement element) {
  final out = StringBuffer();
  _write(element, out);
  return out.toString();
}

void _write(XmlElement element, StringBuffer out) {
  final children = element.children
      .where((n) => n is XmlElement || n is XmlText || n is XmlCDATA)
      .toList(growable: false);
  out
    ..write('<')
    ..write(element.name.qualified);
  for (final attribute in element.attributes) {
    out
      ..write(' ')
      ..write(attribute.name.qualified)
      ..write('="');
    omemo2AppendEncodedEntities(attribute.value, out);
    out.write('"');
  }
  if (children.isEmpty) {
    out.write('/>');
    return;
  }
  out.write('>');
  for (final child in children) {
    if (child is XmlElement) {
      _write(child, out);
    } else {
      omemo2AppendEncodedEntities(child.value ?? '', out);
    }
  }
  out
    ..write('</')
    ..write(element.name.qualified)
    ..write('>');
}

/// monocles `XmlHelper.appendEncodedEntities`: text without `<`, `&`, `"` or
/// control characters is written verbatim; otherwise `& < > " '` are escaped
/// and control characters dropped.
void omemo2AppendEncodedEntities(String content, StringBuffer out) {
  var needsWork = false;
  for (var i = 0; i < content.length; i++) {
    final c = content.codeUnitAt(i);
    if (c == 0x3C || c == 0x26 || c == 0x22 || _isInvalidXmlChar(c)) {
      needsWork = true;
      break;
    }
  }
  if (!needsWork) {
    out.write(content);
    return;
  }
  for (var i = 0; i < content.length; i++) {
    final c = content.codeUnitAt(i);
    switch (c) {
      case 0x26:
        out.write('&amp;');
      case 0x3C:
        out.write('&lt;');
      case 0x3E:
        out.write('&gt;');
      case 0x22:
        out.write('&quot;');
      case 0x27:
        out.write('&apos;');
      default:
        if (!_isInvalidXmlChar(c)) out.writeCharCode(c);
    }
  }
}

bool _isInvalidXmlChar(int c) =>
    (c <= 0x1F || c == 0x7F) && c != 0x09 && c != 0x0A && c != 0x0D;

/// An element with an explicit `xmlns` attribute and optional text, the
/// shape monocles builds with `new Element(name, xmlns).setContent(text)`.
XmlElement omemo2Element(
  String name, {
  String? xmlns,
  Map<String, String> attributes = const {},
  String? text,
  Iterable<XmlNode> children = const [],
}) => XmlElement(
  XmlName(name),
  [
    if (xmlns != null) XmlAttribute(XmlName('xmlns'), xmlns),
    for (final e in attributes.entries) XmlAttribute(XmlName(e.key), e.value),
  ],
  [if (text != null) XmlText(text), ...children],
);

/// monocles `Element.getAttribute("xmlns")`: the explicit declaration only.
String? omemo2ExplicitNamespace(XmlElement element) =>
    element.getAttribute('xmlns');

/// First direct child named [name] (any namespace), like `findChild(name)`.
XmlElement? omemo2FindChild(XmlElement parent, String name) {
  for (final child in parent.childElements) {
    if (child.name.qualified == name) return child;
  }
  return null;
}

/// `findChildContent(name)`: concatenated text of the first such child.
String? omemo2FindChildContent(XmlElement parent, String name) =>
    omemo2FindChild(parent, name)?.innerText;
