// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import GuacamoleLib from './guacamole-common';

interface Layer {
  toCanvas(): HTMLCanvasElement;
}
const { Layer } = GuacamoleLib as unknown as { Layer: new (width: number, height: number) => Layer };

// guacd sends the pointer, and ends a first frame, before the size of the
// desktop when the server takes a moment to answer, as Windows does. The
// replay copies every layer at its first frame: an exception there left it
// at 0:00 for good.
describe('Guacamole.Layer.toCanvas', () => {
  const drawImage = vi.fn((image: HTMLCanvasElement) => {
    // What browsers do.
    if (image.width === 0 || image.height === 0) throw new DOMException('canvas of width or height 0', 'InvalidStateError');
  });
  beforeEach(() => {
    drawImage.mockClear();
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({
      drawImage,
      save: () => undefined,
      restore: () => undefined,
    } as never);
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('copies a layer without a size as an empty canvas', () => {
    const canvas = new Layer(0, 0).toCanvas();
    expect([canvas.width, canvas.height]).toEqual([0, 0]);
    expect(drawImage).not.toHaveBeenCalled();
  });

  it('copies the image of a layer that has one', () => {
    const canvas = new Layer(64, 32).toCanvas();
    expect([canvas.width, canvas.height]).toEqual([64, 32]);
    expect(drawImage).toHaveBeenCalledTimes(1);
  });
});
