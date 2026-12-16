# Lint baseline

`cSploit/lint-baseline.xml` contiene **solo** los 306 errores heredados de
traducción de la corrida inicial (292 `MissingTranslation` + 14
`ExtraTranslation`, generado por `updateLintBaseline` en CI el 2026-12-16 y
recortado a errores: los 351 avisos no están en el baseline y siguen
visibles en el informe).

El resto de errores de lint se corrigió en código. Cualquier error nuevo,
incluida una cadena nueva sin traducir, no está en el baseline y pone la
CI en rojo. Para reducir el baseline hay que traducir o retirar cadenas
obsoletas, no regenerarlo sin revisar.
