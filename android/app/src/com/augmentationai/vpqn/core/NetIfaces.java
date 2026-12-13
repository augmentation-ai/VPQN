/* SPDX-License-Identifier: AGPL-3.0-or-later */
package com.augmentationai.vpqn.core;

import java.util.List;

/**
 * Formats Android network interface state for go/mobile InterfaceLister:
 * "name index mtu flags | addr/prefix addr/prefix" (flags from u b l p m, else "-").
 */
public final class NetIfaces {
    private NetIfaces() {}

    public static final class If {
        public final String name;
        public final int index, mtu;
        public final boolean up, broadcast, loopback, p2p, multicast;
        public final List<String> addrs;

        public If(String name, int index, int mtu, boolean up, boolean broadcast, boolean loopback, boolean p2p,
                  boolean multicast, List<String> addrs) {
            this.name = name;
            this.index = index;
            this.mtu = mtu;
            this.up = up;
            this.broadcast = broadcast;
            this.loopback = loopback;
            this.p2p = p2p;
            this.multicast = multicast;
            this.addrs = addrs;
        }
    }

    public static String flags(If i) {
        StringBuilder b = new StringBuilder();
        if (i.up) b.append('u');
        if (i.broadcast) b.append('b');
        if (i.loopback) b.append('l');
        if (i.p2p) b.append('p');
        if (i.multicast) b.append('m');
        return b.length() == 0 ? "-" : b.toString();
    }

    public static String format(List<If> ifs) {
        StringBuilder out = new StringBuilder();
        if (ifs == null) return "";
        for (If i : ifs) {
            String name = i.name == null ? "" : i.name.replaceAll("[\\s|]", "_");
            if (name.isEmpty()) continue;
            out.append(name).append(' ').append(i.index).append(' ').append(i.mtu).append(' ').append(flags(i)).append(" |");
            if (i.addrs != null) {
                for (String a : i.addrs) {
                    if (a == null) continue;
                    String s = a.startsWith("/") ? a.substring(1) : a;
                    int pct = s.indexOf('%');
                    if (pct >= 0) {
                        int slash = s.indexOf('/', pct);
                        s = s.substring(0, pct) + (slash >= 0 ? s.substring(slash) : "");
                    }
                    if (!s.isEmpty() && !s.contains(" ")) out.append(' ').append(s);
                }
            }
            out.append('\n');
        }
        return out.toString();
    }
}
