package vroom;

import android.content.ClipData;
import android.content.IOnPrimaryClipChangedListener;
import android.os.IBinder;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;

/**
 * Clipboard bridge for vroom, run over adb:
 *   CLASSPATH=/data/local/tmp/vroom-android.dex app_process / vroom.Clip [PACKAGE]
 * as uid shell (PACKAGE com.android.shell, the default: it may read the
 * clipboard in the background, READ_CLIPBOARD_IN_BACKGROUND), or as
 * another uid with a package of its own. No app, IME or focus needed.
 *
 * Frames both ways: 1 byte type, u32 big-endian length, UTF-8 text.
 *   to the host:   'H' version (once), 'C' the clipboard changed (not
 *                  at start) / was asked
 *   from the host: 'S' set the clipboard, 'G' send it now
 * Ends when stdin ends (the adb stream closed).
 */
public final class Clip {
    static final String VERSION = "vroom-clip 1";
    static String pkg = "com.android.shell";
    /** Longest text either way; the host has its own, smaller, limit. */
    static final int MAX = 8 << 20;

    static Object clipboard;
    static DataOutputStream out;
    /** The last text seen or set: not reported again. */
    static String last;

    public static void main(String[] args) throws Exception {
        if (args.length > 0) {
            pkg = args[0];
        }
        out = new DataOutputStream(System.out);
        Class<?> sm = Class.forName("android.os.ServiceManager");
        IBinder b = (IBinder) sm.getMethod("getService", String.class).invoke(null, "clipboard");
        if (b == null) {
            throw new IllegalStateException("no clipboard service");
        }
        clipboard = Class.forName("android.content.IClipboard$Stub").getMethod("asInterface", IBinder.class).invoke(null, b);
        send('H', VERSION);
        call("addPrimaryClipChangedListener", new IOnPrimaryClipChangedListener.Stub() {
            @Override
            public void dispatchPrimaryClipChanged() {
                report(false);
            }
        }, null);
        // What's there now isn't news: only changes (and 'G') are sent.
        last = text((ClipData) call("getPrimaryClip", null, null));
        if (last == null) {
            last = "";
        }
        DataInputStream in = new DataInputStream(System.in);
        while (true) {
            int type;
            byte[] data;
            try {
                type = in.readUnsignedByte();
                int n = in.readInt();
                if (n < 0 || n > MAX) {
                    throw new IOException("frame too big");
                }
                data = new byte[n];
                in.readFully(data);
            } catch (EOFException e) {
                break;
            }
            if (type == 'S') {
                String t = new String(data, StandardCharsets.UTF_8);
                synchronized (Clip.class) {
                    last = t;
                }
                call("setPrimaryClip", null, ClipData.newPlainText("vroom", t));
            } else if (type == 'G') {
                report(true);
            }
        }
        System.exit(0);
    }

    /** Send the clipboard's text if it changed (or `always`). */
    static void report(boolean always) {
        try {
            ClipData c = (ClipData) call("getPrimaryClip", null, null);
            String t = text(c);
            if (t == null) {
                t = "";
            }
            synchronized (Clip.class) {
                if (!always && t.equals(last)) {
                    return;
                }
                last = t;
            }
            send('C', t);
        } catch (Exception e) {
            System.err.println("vroom-clip: " + e);
        }
    }

    static String text(ClipData c) {
        if (c == null || c.getItemCount() == 0) {
            return null;
        }
        ClipData.Item i = c.getItemAt(0);
        if (i.getText() != null) {
            return i.getText().toString();
        }
        if (i.getHtmlText() != null) {
            return i.getHtmlText();
        }
        return i.getUri() != null ? i.getUri().toString() : null;
    }

    static void send(int type, String t) throws IOException {
        byte[] b = t.getBytes(StandardCharsets.UTF_8);
        if (b.length > MAX) {
            return;
        }
        synchronized (out) {
            out.writeByte(type);
            out.writeInt(b.length);
            out.write(b);
            out.flush();
        }
    }

    /**
     * IClipboard's method `name`, whatever this release's arguments:
     * the listener or clip where one goes, then our package and a null
     * attribution tag for the strings, user 0 and the default device for
     * the ints.
     */
    static Object call(String name, Object listener, ClipData clip) throws Exception {
        for (Method m : clipboard.getClass().getMethods()) {
            if (!m.getName().equals(name)) {
                continue;
            }
            Class<?>[] p = m.getParameterTypes();
            Object[] a = new Object[p.length];
            int strings = 0;
            for (int i = 0; i < p.length; i++) {
                if (p[i] == String.class) {
                    a[i] = strings++ == 0 ? pkg : null;
                } else if (p[i] == int.class) {
                    a[i] = 0;
                } else if (p[i] == ClipData.class) {
                    a[i] = clip;
                } else if (p[i] == IOnPrimaryClipChangedListener.class) {
                    a[i] = listener;
                } else {
                    a[i] = null;
                }
            }
            return m.invoke(clipboard, a);
        }
        throw new NoSuchMethodException("IClipboard." + name);
    }
}
