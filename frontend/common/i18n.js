// Shared by the trusted shell and each LuCI frame. Each document owns its map.
(() => {
  "use strict";

  const encoder = new TextEncoder();
  const headerKey = "00000000";
  let catalog = {};
  let selectForm = null;

  // Match lmo_canon_hash: collapse C whitespace separately in context and id.
  function canonical(text) {
    return String(text).replace(/[\t-\r ]+/g, " ").replace(/^ | $/g, "");
  }

  function hash(text, context, form) {
    let key = canonical(text);
    if (context != null) key = canonical(context) + "\x01" + key;
    if (form != null) key += "\x02" + form;
    const bytes = encoder.encode(key);
    if (!bytes.length || bytes.length >= 4096) return headerKey;

    // Paul Hsieh's SuperFastHash, including the signed trailing byte in lmo.c. See NOTICE.
    let h = bytes.length;
    let i = 0;
    for (; i + 4 <= bytes.length; i += 4) {
      h += bytes[i] | (bytes[i + 1] << 8);
      const high = bytes[i + 2] | (bytes[i + 3] << 8);
      h = (h << 16) ^ (high << 11) ^ h;
      h += h >>> 11;
    }
    const rem = bytes.length - i;
    if (rem >= 2) h += bytes[i] | (bytes[i + 1] << 8);
    if (rem === 3) {
      h ^= h << 16;
      h ^= ((bytes[i + 2] << 24) >> 24) << 18;
      h += h >>> 11;
    } else if (rem === 2) {
      h ^= h << 11;
      h += h >>> 17;
    } else if (rem === 1) {
      h += (bytes[i] << 24) >> 24;
      h ^= h << 10;
      h += h >>> 1;
    }
    h ^= h << 3;
    h += h >>> 5;
    h ^= h << 4;
    h += h >>> 17;
    h ^= h << 25;
    h += h >>> 6;
    return (h >>> 0).toString(16).padStart(8, "0");
  }

  const precedence = {
    "||": 1, "&&": 2, "==": 3, "!=": 3,
    "<": 4, ">": 4, "<=": 4, ">=": 4,
    "+": 5, "-": 5, "*": 6, "/": 6, "%": 6,
  };

  function integer(value) {
    if (!Number.isSafeInteger(value)) throw new RangeError("Invalid plural arithmetic");
    return value;
  }

  function binary(op, left, right) {
    switch (op) {
      case "||": return n => Number(Boolean(left(n) || right(n)));
      case "&&": return n => Number(Boolean(left(n) && right(n)));
      case "==": return n => Number(left(n) === right(n));
      case "!=": return n => Number(left(n) !== right(n));
      case "<": return n => Number(left(n) < right(n));
      case ">": return n => Number(left(n) > right(n));
      case "<=": return n => Number(left(n) <= right(n));
      case ">=": return n => Number(left(n) >= right(n));
      case "+": return n => integer(left(n) + right(n));
      case "-": return n => integer(left(n) - right(n));
      case "*": return n => integer(left(n) * right(n));
      case "/": return n => integer(Math.trunc(left(n) / right(n)));
      case "%": return n => integer(left(n) % right(n));
    }
  }

  // Parse once per catalog. Only the chosen branches are evaluated, so a
  // conditional can guard division by zero. No catalog text becomes JS code.
  function parseFormula(header) {
    if (typeof header !== "string" || header.length > 2048) return null;
    const fields = /^\s*nplurals\s*=\s*(10|[1-9])\s*;\s*plural\s*=\s*([^;]+);?\s*$/.exec(header);
    if (!fields) return null;
    const count = Number(fields[1]);
    const tokens = fields[2].match(/\d+|&&|\|\||==|!=|<=|>=|\S/g);
    if (!tokens || tokens.length > 256) return null;
    let pos = 0;

    function requireToken(expected) {
      if (tokens[pos++] !== expected) throw new SyntaxError("Incomplete plural expression");
    }

    function expression(min, depth) {
      if (depth > 32) throw new SyntaxError("Excessive plural nesting");
      const token = tokens[pos++];
      let result;
      if (token === "(") {
        result = expression(0, depth + 1);
        requireToken(")");
      } else if (token === "!" || token === "-") {
        const operand = expression(7, depth + 1);
        result = token === "!" ? n => Number(!operand(n)) : n => -operand(n);
      } else if (token === "n") {
        result = n => n;
      } else if (/^\d+$/.test(token)) {
        const value = integer(Number(token));
        result = () => value;
      } else {
        throw new SyntaxError("Invalid plural expression");
      }

      while (precedence[tokens[pos]] >= min) {
        const op = tokens[pos++];
        result = binary(op, result, expression(precedence[op] + 1, depth + 1));
      }
      if (min === 0 && tokens[pos] === "?") {
        pos++;
        const yes = expression(0, depth + 1);
        requireToken(":");
        const no = expression(0, depth + 1);
        return n => result(n) ? yes(n) : no(n);
      }
      return result;
    }

    const choose = expression(0, 0);
    if (pos !== tokens.length) return null;
    return n => {
      const index = choose(n);
      return index >= 0 && index < count ? index : null;
    };
  }

  function setCatalog(lang, map) {
    catalog = map || {};
    if (globalThis.document?.documentElement) document.documentElement.lang = lang || "en";
    try {
      selectForm = parseFormula(catalog[headerKey]);
    } catch {
      selectForm = null;
    }
  }

  function lookup(id, fallback) {
    const value = id !== headerKey && catalog[id];
    return typeof value === "string" && value ? value : fallback;
  }

  // Without a translation the argument itself comes back, as from cbi.js: a
  // view that wants no heading calls _() and passes the result on. Only a text
  // is looked up: null is not the message "null".
  function _(text, context) {
    if (typeof text !== "string" || !text) return text;
    return lookup(hash(text, context), text);
  }

  function N_(n, singular, plural, context) {
    const count = Number(n);
    const fallback = count === 1 ? singular : plural;
    if (!selectForm || !Number.isSafeInteger(count)) return fallback;
    try {
      // One rule serves all packages. A package that counts fewer forms than
      // the rule has a lower one.
      for (let form = selectForm(count) ?? -1; form >= 0; form--) {
        const text = lookup(hash(singular, context, form), null);
        if (text) return text;
      }
      return fallback;
    } catch {
      return fallback;
    }
  }

  function format(text, ...args) {
    let next = 0;
    return text.replace(/%%|%(?:([1-9]\d*)\$)?([sd])/g, (match, pos, type) => {
      if (match === "%%") return "%";
      const index = pos ? Number(pos) - 1 : next++;
      if (index >= args.length) return match;
      return String(type === "d" ? Math.trunc(Number(args[index])) : args[index]);
    });
  }

  globalThis.LuciI18n = Object.freeze({ setCatalog, _, N_, format, hash });
})();
