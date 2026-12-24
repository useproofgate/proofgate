import fs from "node:fs";
import path from "node:path";
import pixelmatch from "pixelmatch";
import { PNG } from "pngjs";
import type { VisualDiffResult } from "../types.js";

function padToSize(img: PNG, targetW: number, targetH: number): PNG {
  if (img.width === targetW && img.height === targetH) return img;
  const padded = new PNG({ width: targetW, height: targetH, fill: true });
  padded.data.fill(255);
  PNG.bitblt(img, padded, 0, 0, Math.min(img.width, targetW), Math.min(img.height, targetH), 0, 0);
  return padded;
}

/**
 * Computes a pixel-level visual diff between a base screenshot and a head screenshot,
 * saving both the base PNG and the highlighted diff mask PNG.
 */
export function computeVisualDiff(
  baseBuf: Buffer,
  headBuf: Buffer,
  screenshotsDir: string,
  filePrefix: string
): VisualDiffResult {
  const baseImgRaw = PNG.sync.read(baseBuf);
  const headImgRaw = PNG.sync.read(headBuf);

  const width = Math.max(baseImgRaw.width, headImgRaw.width);
  const height = Math.max(baseImgRaw.height, headImgRaw.height);

  const baseImg = padToSize(baseImgRaw, width, height);
  const headImg = padToSize(headImgRaw, width, height);
  const diffImg = new PNG({ width, height });

  const diffPixels = pixelmatch(baseImg.data, headImg.data, diffImg.data, width, height, {
    threshold: 0.12,
    alpha: 0.25,
    diffColor: [220, 38, 38],
  });

  const totalPixels = width * height;
  const diffPercent = totalPixels > 0 ? Number(((diffPixels / totalPixels) * 100).toFixed(2)) : 0;

  const baseScreenshotPath = path.join(screenshotsDir, `${filePrefix}_base.png`);
  const diffScreenshotPath = path.join(screenshotsDir, `${filePrefix}_diff.png`);
  fs.writeFileSync(baseScreenshotPath, baseBuf);
  const diffBuf = PNG.sync.write(diffImg);
  fs.writeFileSync(diffScreenshotPath, diffBuf);

  return {
    diffPixels,
    totalPixels,
    diffPercent,
    changed: diffPixels > 0,
    baseScreenshotPath,
    baseScreenshotDataUrl: `data:image/png;base64,${baseBuf.toString("base64")}`,
    diffScreenshotPath,
    diffScreenshotDataUrl: `data:image/png;base64,${diffBuf.toString("base64")}`,
  };
}
