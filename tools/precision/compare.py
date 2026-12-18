#!/usr/bin/env python3
"""Comparación visual medible referencia vs captura CI.

Uso: compare.py referencia.webp captura.png salida_dir
Recorta el marco del teléfono de la referencia (fracciones
medidas), redimensiona la captura a ese tamaño y calcula
SSIM (ventana 11x11 gaussiana aprox. por bloques), PSNR,
ΔE CIE76 en LAB (media/mediana/p90), métricas por regiones
(cabecera/héroe/contenido/navegación) y genera superposición
50% y mapa de diferencia. Sin dependencias fuera de PIL+numpy.
"""
import sys, os, json, math
import numpy as np
from PIL import Image

# Marco de pantalla del mockup (fracciones medidas sobre
# 1008x2240 en las tres referencias).
CROP = (0.085, 0.042, 0.915, 0.958)
REGIONS = {
    "cabecera": (0.0, 0.0, 1.0, 0.12),
    "heroe": (0.0, 0.12, 1.0, 0.34),
    "contenido": (0.0, 0.34, 1.0, 0.88),
    "navegacion": (0.0, 0.88, 1.0, 1.0),
}

def srgb_to_lab(rgb):
    x = rgb / 255.0
    x = np.where(x <= 0.04045, x / 12.92, ((x + 0.055) / 1.055) ** 2.4)
    m = np.array([[0.4124,0.3576,0.1805],[0.2126,0.7152,0.0722],[0.0193,0.1192,0.9505]])
    xyz = x @ m.T
    xyz = xyz / np.array([0.95047, 1.0, 1.08883])
    f = np.where(xyz > 0.008856, np.cbrt(xyz), 7.787 * xyz + 16/116)
    return np.stack([116*f[...,1]-16, 500*(f[...,0]-f[...,1]),
                     200*(f[...,1]-f[...,2])], axis=-1)

def ssim(a, b):
    # SSIM por bloques 16x16 sobre luminancia (aprox. estándar).
    ga = a @ np.array([0.299,0.587,0.114]); gb = b @ np.array([0.299,0.587,0.114])
    h, w = ga.shape; bs = 16; vals = []
    c1, c2 = (0.01*255)**2, (0.03*255)**2
    for y in range(0, h-bs+1, bs):
        for x in range(0, w-bs+1, bs):
            pa = ga[y:y+bs, x:x+bs]; pb = gb[y:y+bs, x:x+bs]
            ma, mb = pa.mean(), pb.mean()
            va, vb = pa.var(), pb.var()
            cov = ((pa-ma)*(pb-mb)).mean()
            vals.append(((2*ma*mb+c1)*(2*cov+c2)) /
                        ((ma*ma+mb*mb+c1)*(va+vb+c2)))
    return float(np.mean(vals)) if vals else 0.0

def metrics(a, b):
    diff = a.astype(float) - b.astype(float)
    mse = float(np.mean(diff**2))
    psnr = float('inf') if mse == 0 else 10*math.log10(255**2/mse)
    de = np.sqrt(np.sum((srgb_to_lab(a.astype(float)) -
                         srgb_to_lab(b.astype(float)))**2, axis=-1))
    return {
        "ssim": round(ssim(a.astype(float), b.astype(float)), 4),
        "psnr_db": round(psnr, 2) if psnr != float('inf') else None,
        "mse": round(mse, 2),
        "mae": round(float(np.mean(np.abs(diff))), 2),
        "rmse": round(float(np.sqrt(mse)), 2),
        "lab_delta_e_mean": round(float(de.mean()), 2),
        "lab_delta_e_median": round(float(np.median(de)), 2),
        "lab_delta_e_p90": round(float(np.percentile(de, 90)), 2),
        "mean_rgb_ref": '#%02X%02X%02X' % tuple(a.reshape(-1,3).mean(0).astype(int)),
        "mean_rgb_cap": '#%02X%02X%02X' % tuple(b.reshape(-1,3).mean(0).astype(int)),
    }

def main():
    ref_path, cap_path, out = sys.argv[1], sys.argv[2], sys.argv[3]
    crop = CROP
    if len(sys.argv) > 4 and sys.argv[4]:
        crop = tuple(float(x) for x in sys.argv[4].split(","))
    os.makedirs(out, exist_ok=True)
    ref = Image.open(ref_path).convert("RGB")
    w, h = ref.size
    box = (int(crop[0]*w), int(crop[1]*h), int(crop[2]*w), int(crop[3]*h))
    ref = ref.crop(box)
    cap = Image.open(cap_path).convert("RGB").resize(ref.size, Image.LANCZOS)
    a, b = np.array(ref), np.array(cap)
    result = {"size": list(ref.size), "global": metrics(a, b), "regions": {}}
    for name, (x0,y0,x1,y1) in REGIONS.items():
        H, W = a.shape[:2]
        ra = a[int(y0*H):int(y1*H), int(x0*W):int(x1*W)]
        rb = b[int(y0*H):int(y1*H), int(x0*W):int(x1*W)]
        result["regions"][name] = metrics(ra, rb)
    Image.blend(ref, cap, 0.5).save(os.path.join(out, "superposicion.png"))
    diff = np.clip(np.abs(a.astype(int)-b.astype(int))*3, 0, 255).astype(np.uint8)
    Image.fromarray(diff).save(os.path.join(out, "diferencia.png"))
    ref.save(os.path.join(out, "referencia-recortada.png"))
    cap.save(os.path.join(out, "captura-1a1.png"))
    with open(os.path.join(out, "metricas.json"), "w") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    print(json.dumps(result, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
