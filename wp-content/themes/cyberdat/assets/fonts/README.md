# Inter

`inter-latin-wght.woff2`: Inter 4.001, Copyright 2016 The Inter Project Authors (https://github.com/rsms/inter), SIL Open
Font License 1.1 (`LICENSE-Inter-OFL-1.1.txt`). Made from `inter-latin-wght-normal.woff2` of `@fontsource-variable/inter`
5.3.2 with fontTools: weights 400 to 800, Latin-1 and common punctuation (27 KB instead of 48 KB).

```sh
fonttools varLib.instancer inter-latin-wght-normal.woff2 wght=400:800 -o i.ttf
fonttools subset i.ttf --flavor=woff2 --layout-features=kern,liga,calt,ccmp,locl,mark,mkmk,tnum \
  --unicodes=U+0020-007E,U+00A0-00FF,U+0131,U+0152,U+0153,U+2010-2015,U+2018-201E,U+2020-2022,U+2026,U+2039,U+203A,U+20AC,U+2122,U+2190-2193,U+2196-2199,U+2212
```
