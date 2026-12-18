# 10 diseños futuristas (ZIP) — Prompt Maestro 1:1

Inventario: `csploit-10-disenos-futuristas.zip`, 10 WebP
(9 de 1408×1760 y el 5 apaisado 2288×1088). Son láminas de
presentación con varias pantallas y marcas ajenas
(NetSentinel/RedGuard/NetShield…), no una pantalla única:
no existe recorte 1:1 de una sola interfaz comparable.
Se conservan los 3 diseños anteriores; los 10 nuevos son
las opciones 4–13 en Ajustes > Temas > Diseños, selector
funcional que persiste y aplica en vivo (motor único
`CSploitTokens`, estados normal/presionado/seleccionado/
deshabilitado/cargando/error/vacío). Icono/nombre aprobados
y funciones reales intactos; core C intacto.

## Forense medido de píxeles (PIL/numpy)
Dominantes cuantizados, acentos saturados (mediana/p90) y
tonos dominantes; primario aplicado = p90 medido.

| ZIP | Opción | Media | Dominante | Acentos | Mediana | p90 aplicado | Tonos | Navegación | Radio |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 4 | #121B20 | #081818 32,8% | 2,5% | #1F737A | #3ED1DE | 180-210° 74% | riel | 18 |
| 2 | 5 | #0E141A | #080808 47,2% | 2,3% | #1F657B | #49C0F0 | 180-210° 80% | muelle | 14 |
| 3 | 6 | #12191F | #080808 37,0% | 3,2% | #2E7292 | #64CBF3 | 180-210° 87% | muelle | 16 |
| 4 | 7 | #0F1A25 | #080818 29,8% | 4,0% | #21617F | #48B1D1 | 180-210° 72% | muelle | 20 |
| 5 | 8 | #101A24 | #080818 25,5% | 2,2% | #1D6176 | #49A5D4 | 180-210° 85% | riel | 12 |
| 6 | 9 | #0E1925 | #080818 32,7% | 3,8% | #266895 | #4CC5F0 | 180-210° 69% | muelle | 22 |
| 7 | 10 | #121A22 | #080808 31,6% | 4,3% | #216599 | #53BCEE | 180-210° 60% | muelle | 18 |
| 8 | 11 | #0E1825 | #080818 34,7% | 4,2% | #235878 | #57B8EE | 180-210° 66% | muelle | 24 |
| 9 | 12 | #0C1622 | #080808 32,7% | 3,4% | #1D567F | #45ACE5 | 180-210° 65% | riel | 16 |
| 10 | 13 | #0E1924 | #080818 31,6% | 2,8% | #1F6C72 | #70BEC0 | 180-210° 66% | muelle | 20 |

Geometría/materiales: fondos casi negros azulados,
tarjetas oscuras con borde luminoso cian, degradados
cian→azul/violeta (10: toque rosa 330-360° 9%), sombras
con tinte de acento y relieve bisel del motor existente;
márgenes/espaciados por diseño (14–22dp / 8–14dp).
Tipografía e iconos de las láminas no identificables ni
licenciados: sustituto Roboto + iconografía propia,
documentado. Sin blur real de fondo (degradado+borde).

## Validación
Capturas de los 13 diseños en emulador KVM de GitHub
Actions (`visual-precision.yml`, clon pruebas; nunca el
teléfono), superposición 50%, diferencia ×3 y métricas
SSIM/PSNR/MAE/RMSE/ΔE LAB por regiones
(`tools/precision/compare.py`). Opciones 1–3 con recorte
de marco medido; 4–13 contra la lámina completa, por lo
que la clase A–E saldrá baja por contenido (varias
pantallas y marca ajena frente a una pantalla real con
marca aprobada y datos reales): se reporta la medición
real, sin afirmar A ni 100%. Bucle: captura → métricas
por región → ajuste de tokens → nueva captura.
