// The original web application has no platform credential prompt or local keyring.
export function prepare() {
  return {
    call(text: string) {
      try {
        if (JSON.parse(text)?.op === "kind") {
          return '{"state":"done","value":"web"}';
        }
      } catch {
        return '{"state":"error"}';
      }
      return '{"state":"unavailable","available":false,"saved":false}';
    }
  };
}
