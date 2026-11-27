export function isMacOS(): boolean {
  if (typeof navigator === "undefined") return false;
  const ua = navigator.userAgent || "";
  const plat = navigator.platform || "";
  return /mac/i.test(plat) || /Macintosh|Mac OS X/i.test(ua);
}
