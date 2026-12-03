// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Types of the part of Apache Guacamole's guacamole-common-js (1.6.0) the
// console uses: written for BastionOS from the library's documentation.

// Types only: import type { Guacamole }. The value is the default export.
export declare namespace Guacamole {
  class Status {
    code: number;
    message?: string;
  }

  class Tunnel {
    constructor();
    static readonly State: { CONNECTING: 0; OPEN: 1; CLOSED: 2; UNSTABLE: 3 };
    state: number;
    setState(state: number): void;
    connect(data?: string): void;
    disconnect(): void;
    sendMessage(...elements: unknown[]): void;
    isConnected(): boolean;
    oninstruction: ((opcode: string, args: string[]) => void) | null;
    onstatechange: ((state: number) => void) | null;
    onerror: ((status: Status) => void) | null;
  }

  class Parser {
    constructor();
    receive(packet: string, isBuffer?: boolean): void;
    oninstruction: ((opcode: string, args: string[]) => void) | null;
  }

  class Display {
    getElement(): HTMLElement;
    getWidth(): number;
    getHeight(): number;
    getScale(): number;
    scale(scale: number): void;
    showCursor(shown: boolean): void;
    onresize: ((width: number, height: number) => void) | null;
  }

  class InputStream {
    index: number;
  }

  class OutputStream {
    index: number;
  }

  class StringReader {
    constructor(stream: InputStream);
    ontext: ((text: string) => void) | null;
    onend: (() => void) | null;
  }

  class StringWriter {
    constructor(stream: OutputStream);
    sendText(text: string): void;
    sendEnd(): void;
  }

  namespace Mouse {
    class State {
      x: number;
      y: number;
      left: boolean;
      middle: boolean;
      right: boolean;
      up: boolean;
      down: boolean;
    }
    class Event {
      state: State;
    }
  }

  class Mouse {
    constructor(element: HTMLElement);
    onEach(types: string[], handler: (e: Mouse.Event) => void): void;
  }

  class Keyboard {
    constructor(element: HTMLElement | Document);
    onkeydown: ((keysym: number) => boolean | undefined) | null;
    onkeyup: ((keysym: number) => void) | null;
    reset(): void;
  }

  class Client {
    constructor(tunnel: Tunnel);
    connect(data?: string): void;
    disconnect(): void;
    getDisplay(): Display;
    sendKeyEvent(pressed: 0 | 1 | boolean, keysym: number): void;
    sendMouseState(state: Mouse.State, applyDisplayScale?: boolean): void;
    sendSize(width: number, height: number): void;
    createClipboardStream(mimetype: string): OutputStream;
    onclipboard: ((stream: InputStream, mimetype: string) => void) | null;
    onerror: ((status: Status) => void) | null;
    onstatechange: ((state: number) => void) | null;
    onname: ((name: string) => void) | null;
  }

  class SessionRecording {
    constructor(source: Blob | Tunnel, refreshInterval?: number);
    connect(data?: string): void;
    disconnect(): void;
    abort(): void;
    getDisplay(): Display;
    isPlaying(): boolean;
    getPosition(): number;
    getDuration(): number;
    play(): void;
    pause(): void;
    seek(position: number, callback?: () => void): void;
    onload: (() => void) | null;
    onerror: ((message: string) => void) | null;
    onprogress: ((duration: number, parsedSize: number) => void) | null;
    onplay: (() => void) | null;
    onpause: (() => void) | null;
    onseek: ((position: number, current: number, total: number) => void) | null;
  }
}

declare const GuacamoleModule: typeof Guacamole;
export default GuacamoleModule;
