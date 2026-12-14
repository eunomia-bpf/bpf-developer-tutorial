<!-- Translated from src/1-helloworld/README.md @ 95377603c6aba7baf1d1bf1eaefa110164ef2d2b -->

# eBPF Tutorial by Example 1: Hello World, फ्रेमवर्क और डेवलपमेंट

इस ब्लॉग पोस्ट में हम eBPF (Extended Berkeley Packet Filter) के बुनियादी फ्रेमवर्क और डेवलपमेंट प्रक्रिया को गहराई से समझेंगे। eBPF, Linux kernel पर चलने वाला एक शक्तिशाली network और performance analysis टूल है, जो डेवलपर्स को kernel runtime पर user-defined कोड को डायनैमिक रूप से लोड, अपडेट और चलाने की क्षमता देता है। इससे डेवलपर्स कुशल और सुरक्षित kernel-स्तर की network monitoring, performance analysis और troubleshooting जैसी सुविधाएँ लागू कर पाते हैं।

यह लेख eBPF Tutorial by Example का दूसरा भाग है, जिसमें हम इस पर ध्यान देंगे कि एक सरल eBPF प्रोग्राम कैसे लिखा जाए, और व्यावहारिक उदाहरणों के ज़रिए पूरी डेवलपमेंट प्रक्रिया दिखाएँगे। इस ट्यूटोरियल को पढ़ने से पहले सलाह दी जाती है कि आप पहला ट्यूटोरियल पढ़कर eBPF की अवधारणाएँ सीख लें।

eBPF प्रोग्राम डेवलप करते समय चुनने के लिए कई डेवलपमेंट फ्रेमवर्क उपलब्ध हैं, जैसे BCC (BPF Compiler Collection) libbpf, cilium/ebpf, eunomia-bpf आदि। हालाँकि इन टूल्स की विशेषताएँ अलग-अलग हैं, लेकिन इनकी बुनियादी डेवलपमेंट प्रक्रिया मिलती-जुलती है। आगे के हिस्से में हम इन प्रक्रियाओं को विस्तार से समझेंगे और Hello World प्रोग्राम को उदाहरण के रूप में लेकर पाठकों को eBPF डेवलपमेंट के बुनियादी कौशल सिखाएँगे।

यह ट्यूटोरियल आपको eBPF प्रोग्राम्स की बुनियादी संरचना, compilation और loading की प्रक्रिया, user space और kernel space के बीच इंटरैक्शन, साथ ही debugging और optimization की तकनीकें समझने में मदद करेगा। इस ट्यूटोरियल को पढ़कर आप eBPF डेवलपमेंट का बुनियादी ज्ञान हासिल करेंगे और आगे की पढ़ाई और अभ्यास के लिए एक मज़बूत नींव रखेंगे।

## eBPF डेवलपमेंट वातावरण की तैयारी और बुनियादी डेवलपमेंट प्रक्रिया

eBPF प्रोग्राम लिखना शुरू करने से पहले हमें एक उपयुक्त डेवलपमेंट वातावरण तैयार करना होगा और eBPF प्रोग्राम्स की बुनियादी डेवलपमेंट प्रक्रिया समझनी होगी। यह सेक्शन इन विषयों का विस्तृत परिचय देगा।

### ज़रूरी सॉफ़्टवेयर और टूल्स इंस्टॉल करना

eBPF प्रोग्राम डेवलप करने के लिए आपको नीचे दिए गए सॉफ़्टवेयर और टूल्स इंस्टॉल करने होंगे:

- Linux kernel: चूँकि eBPF एक kernel तकनीक है, इसलिए eBPF की सुविधाओं के समर्थन के लिए आपके पास Linux kernel का अपेक्षाकृत नया version होना चाहिए (न्यूनतम version 4.8 और उससे ऊपर, सुझाया गया version 5.15+ या 6.2+ है)।
  - अगर संभव हो, तो Ubuntu का नया version (जैसे 23.10) इंस्टॉल करना बेहतर रहेगा।
- LLVM और Clang: ये टूल्स eBPF प्रोग्राम्स को compile करने के लिए इस्तेमाल होते हैं। LLVM और Clang का नवीनतम version इंस्टॉल करने से आपको सबसे अच्छा eBPF support मिलता है।

एक eBPF प्रोग्राम के दो मुख्य हिस्से होते हैं: kernel space वाला हिस्सा और user space वाला हिस्सा। kernel space वाले हिस्से में eBPF प्रोग्राम का असली लॉजिक होता है, जबकि user space वाला हिस्सा kernel space प्रोग्राम को लोड करने, चलाने और उसकी निगरानी करने के लिए ज़िम्मेदार होता है।

जब आप BCC (BPF Compiler Collection), libbpf, cilium/ebpf या eunomia-bpf जैसा कोई उपयुक्त डेवलपमेंट फ्रेमवर्क चुन लेते हैं, तो आप user space और kernel space प्रोग्राम्स डेवलप करना शुरू कर सकते हैं। BCC टूल को उदाहरण के रूप में लेकर हम eBPF प्रोग्राम्स की बुनियादी डेवलपमेंट प्रक्रिया बताएँगे:

1. BCC टूल इंस्टॉल करना: अपने Linux distribution के अनुसार BCC documentation में दिए गए दिशानिर्देशों का पालन करके BCC टूल और उसकी dependencies इंस्टॉल करें।
2. eBPF प्रोग्राम लिखना (C भाषा): C भाषा में एक सरल eBPF प्रोग्राम लिखें, जैसे Hello World प्रोग्राम। यह प्रोग्राम kernel space में चलाया जा सकता है और कोई खास काम कर सकता है, जैसे network packets गिनना।
3. user space प्रोग्राम लिखना (Python या C आदि): Python या C जैसी भाषाओं में एक user space प्रोग्राम लिखें, जो eBPF प्रोग्राम को लोड करने, चलाने और उसके साथ इंटरैक्ट करने के लिए ज़िम्मेदार हो। इस प्रोग्राम में kernel space eBPF प्रोग्राम को लोड करने और नियंत्रित करने के लिए आपको BCC द्वारा दिए गए API का उपयोग करना होगा।
4. eBPF प्रोग्राम को compile करना: C भाषा में लिखे eBPF प्रोग्राम को ऐसे bytecode में compile करने के लिए BCC टूल का उपयोग करें, जिसे kernel चला सके। BCC runtime पर eBPF प्रोग्राम को सोर्स कोड से डायनैमिक रूप से compile करता है।
5. eBPF प्रोग्राम को लोड करना और चलाना: user space प्रोग्राम में BCC द्वारा दिए गए API का उपयोग करके compile किए गए eBPF प्रोग्राम को kernel space में लोड करें और फिर उसे चलाएँ।
6. eBPF प्रोग्राम के साथ इंटरैक्ट करना: user space प्रोग्राम BCC द्वारा दिए गए API के ज़रिए eBPF प्रोग्राम के साथ इंटरैक्ट करता है और data collection, analysis तथा display जैसी सुविधाएँ लागू करता है। उदाहरण के लिए, network packet के आँकड़े पाने के लिए आप BCC API का उपयोग करके eBPF प्रोग्राम का map data पढ़ सकते हैं।
7. eBPF प्रोग्राम को unload करना: जब eBPF प्रोग्राम की ज़रूरत न रहे, तो user space प्रोग्राम को BCC API का उपयोग करके उसे kernel space से unload कर देना चाहिए।
8. Debugging और optimization: eBPF प्रोग्राम्स को debug और ऑप्टिमाइज़ करने के लिए bpftool जैसे टूल्स का उपयोग करें, जिससे प्रोग्राम का performance और स्थिरता बेहतर हो।

ऊपर दी गई प्रक्रिया से आप BCC टूल का उपयोग करके eBPF प्रोग्राम्स को डेवलप, compile, run और debug कर सकते हैं। ध्यान दें कि libbpf, cilium/ebpf और eunomia-bpf जैसे अन्य फ्रेमवर्क की डेवलपमेंट प्रक्रिया मिलती-जुलती है, लेकिन थोड़ी अलग है। इसलिए फ्रेमवर्क चुनते समय कृपया उसके आधिकारिक documentation और उदाहरण देखें।

हम इस उदाहरण को compile करने और चलाने के लिए eunomia-bpf का उपयोग करते हैं। आप इसे <https://github.com/eunomia-bpf/eunomia-bpf> से इंस्टॉल कर सकते हैं।

## eunomia-bpf डेवलपमेंट टूल्स डाउनलोड और इंस्टॉल करें

आप नीचे दिए गए चरणों से eunomia-bpf डाउनलोड और इंस्टॉल कर सकते हैं:

eBPF प्रोग्राम चलाने के लिए ecli टूल डाउनलोड करें:

```console
$ wget https://aka.pw/bpf-ecli -O ecli && chmod +x ./ecli
$ ./ecli -h
Usage: ecli [--help] [--version] [--json] [--no-cache] url-and-args
```

eBPF kernel कोड को config files या WASM modules में compile करने के लिए compiler toolchain डाउनलोड करें:

```console
$ wget https://github.com/eunomia-bpf/eunomia-bpf/releases/latest/download/ecc && chmod +x ./ecc
$ ./ecc -h
eunomia-bpf compiler
Usage: ecc [OPTIONS] <SOURCE_PATH> [EXPORT_EVENT_HEADER]
....
```

नोट: अगर आप aarch64 प्लेटफ़ॉर्म पर हैं, तो कृपया [ecc-aarch64](https://github.com/eunomia-bpf/eunomia-bpf/releases/latest/download/ecc-aarch64) और [ecli-aarch64](https://github.com/eunomia-bpf/eunomia-bpf/releases/latest/download/ecli-aarch64) का उपयोग करें।

आप docker image का उपयोग करके भी compile कर सकते हैं:

```console
$ docker run -it -v `pwd`/:/src/ ghcr.io/eunomia-bpf/ecc-`uname -m`:latest # Compile using docker. `pwd` should contain *.bpf.c files and *.h files.
export PATH=PATH:~/.eunomia/bin
Compiling bpf object...
Packing ebpf object and config into /src/package.json...
```

## Hello World - न्यूनतम eBPF प्रोग्राम

हम एक सरल eBPF प्रोग्राम से शुरुआत करेंगे, जो kernel में एक संदेश print करता है। हम eunomia-bpf compiler toolchain का उपयोग करके इसे एक BPF bytecode फ़ाइल में compile करेंगे, और फिर ecli टूल से प्रोग्राम को लोड करके चलाएँगे। इस उदाहरण के लिए हम फ़िलहाल user space प्रोग्राम को नज़रअंदाज़ कर सकते हैं।

```c
/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
#define BPF_NO_GLOBAL_DATA
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

typedef unsigned int u32;
typedef int pid_t;
const pid_t pid_filter = 0;

char LICENSE[] SEC("license") = "Dual BSD/GPL";

SEC("tp/syscalls/sys_enter_write")
int handle_tp(void *ctx)
{
 pid_t pid = bpf_get_current_pid_tgid() >> 32;
 if (pid_filter && pid != pid_filter)
  return 0;
 bpf_printk("BPF triggered sys_enter_write from PID %d.\n", pid);
 return 0;
}
```

यह प्रोग्राम एक handle_tp function परिभाषित करता है और SEC macro का उपयोग करके उसे sys_enter_write tracepoint से attach करता है। इसका मतलब है कि हर बार write system call में प्रवेश होने पर यह function चलता है। यह function मौजूदा process का process ID प्राप्त करता है और `bpf_printk` का उपयोग करके उसे kernel log में print करता है।

`SEC("tp/syscalls/sys_enter_write")` macro eBPF loader को बताता है कि इस function को कहाँ attach करना है। इसका format है: tracepoint के लिए `tp`, उसके बाद subsystem (`syscalls`), और फिर विशेष event का नाम (`sys_enter_write`)। अपने सिस्टम पर उपलब्ध tracepoints देखने के लिए आप `sudo ls /sys/kernel/debug/tracing/events/syscalls/` चला सकते हैं।

सबसे ऊपर लिखा `BPF_NO_GLOBAL_DATA` macro पुराने kernels (5.2 से पहले के) के साथ compatibility के लिए है, जो eBPF में global variables को support नहीं करते। अगर आप आधुनिक kernel (5.15+) चला रहे हैं, तो यह पूरी तरह ज़रूरी नहीं है, लेकिन portability के लिए इसे शामिल करने में कोई नुकसान नहीं है।

debugging के लिए `bpf_printk()` function आपका दोस्त है। यह `/sys/kernel/debug/tracing/trace_pipe` में output लिखता है, जो यह देखने का एक आसान तरीका है कि आपका eBPF प्रोग्राम क्या कर रहा है। हालाँकि, इसकी कुछ सीमाएँ हैं जिनके बारे में आपको पता होना चाहिए। यह अधिकतम 3 parameters ही स्वीकार करता है, trace_pipe सभी eBPF प्रोग्राम्स के बीच globally साझा होता है, और बहुत बार होने वाले events पर यह performance को प्रभावित कर सकता है। production उपयोग के लिए आपको ring buffers या perf event arrays का उपयोग करना चाहिए, जिन्हें हम आगे के ट्यूटोरियल्स में समझाएँगे।

`ctx` parameter में tracepoint से जुड़ा data होता है, लेकिन इस सरल उदाहरण में हमें इसकी ज़रूरत नहीं है, इसलिए हम इसे सिर्फ़ `void *` के रूप में declare करते हैं। ज़्यादा एडवांस्ड प्रोग्राम्स में tracepoint के arguments तक पहुँचने के लिए आप इसे cast करेंगे। अंत में, eBPF प्रोग्राम्स को एक integer लौटाना ज़रूरी है - tracepoints के लिए 0 लौटाना सामान्य तरीका है।

इस प्रोग्राम को compile करने और चलाने के लिए आप ecc टूल और ecli कमांड का उपयोग कर सकते हैं। सबसे पहले, Ubuntu/Debian पर यह कमांड चलाएँ:

```shell
sudo apt install clang llvm
```

ecc का उपयोग करके प्रोग्राम compile करें:

```console
$ ./ecc minimal.bpf.c
Compiling bpf object...
Packing ebpf object and config into package.json...
```

या docker image का उपयोग करके compile करें:

```shell
docker run -it -v `pwd`/:/src/ ghcr.io/eunomia-bpf/ecc-`uname -m`:latest
```

फिर ecli का उपयोग करके compile किया गया प्रोग्राम चलाएँ:

```console
$ sudo ./ecli run package.json
Running eBPF program...
```

इस प्रोग्राम को चलाने के बाद आप /sys/kernel/debug/tracing/trace_pipe फ़ाइल देखकर eBPF प्रोग्राम का output देख सकते हैं:

```console
$ sudo cat /sys/kernel/debug/tracing/trace_pipe | grep "BPF triggered sys_enter_write"
           <...>-3840345 [010] d... 3220701.101143: bpf_trace_printk: write system call from PID 3840345.
           <...>-3840345 [010] d... 3220701.101143: bpf_trace_printk: write system call from PID 3840345.
```

जैसे ही आप Ctrl+C दबाकर ecli process को रोकते हैं, संबंधित output भी रुक जाएगा।

अगर आपको कोई output नहीं दिखता, तो हो सकता है कि आपके सिस्टम पर tracing subsystem enable न हो। कुछ Linux distributions में ऐसा होना आम है। आप इसे यह कमांड चलाकर enable कर सकते हैं:

```console
$ sudo sh -c 'echo 1 > /sys/kernel/debug/tracing/tracing_on'
```

अगर फिर भी output नहीं दिखता, तो सुनिश्चित करें कि प्रोग्राम वास्तव में लोड होकर चल रहा है (ecli terminal में आपको "Running eBPF program..." दिखना चाहिए)। दूसरे terminal में `echo "test" > /tmp/test.txt` चलाकर मैन्युअल रूप से कुछ write syscalls trigger करके देखें। आप `sudo bpftool prog list` चलाकर यह भी जाँच सकते हैं कि आपका eBPF प्रोग्राम लोड हुआ है या नहीं।

## eBPF प्रोग्राम का बुनियादी फ्रेमवर्क

जैसा ऊपर बताया गया है, eBPF प्रोग्राम के बुनियादी फ्रेमवर्क में ये शामिल हैं:

- Header files शामिल करना: आपको अन्य फ़ाइलों के साथ "vmlinux.h" और <bpf/bpf_helpers.h> header files शामिल करनी होंगी।
- License परिभाषित करना: आपको एक license परिभाषित करना होगा, आम तौर पर "Dual BSD/GPL" का उपयोग किया जाता है।
- BPF function परिभाषित करना: आपको एक BPF function परिभाषित करना होगा, उदाहरण के लिए handle_tp नाम का, जो void *ctx को parameter के रूप में लेता है और int लौटाता है। यह आम तौर पर C भाषा में लिखा जाता है।
- BPF helper functions का उपयोग करना: BPF function में आप bpf_get_current_pid_tgid() और bpf_printk() जैसे BPF helper functions का उपयोग कर सकते हैं।
- Return value

## Tracepoints

Tracepoints kernel की एक static instrumentation तकनीक है। तकनीकी रूप से ये kernel के सोर्स कोड में रखे गए trace functions ही हैं, जो मूल रूप से सोर्स कोड में डाले गए नियंत्रण-शर्तों (control conditions) वाले probe points हैं, और अतिरिक्त processing functions के साथ post-processing की सुविधा देते हैं। उदाहरण के लिए, kernel में सबसे आम static tracing तरीका printk है, जो log messages output करता है। उदाहरण के लिए, system calls की शुरुआत और अंत, scheduler events, file system operations और disk I/O पर tracepoints मौजूद हैं। Tracepoints पहली बार 2009 में Linux version 2.6.32 में पेश किए गए थे। Tracepoints एक stable API हैं और इनकी संख्या सीमित है।

## GitHub Templates: eBPF प्रोजेक्ट्स और डेवलपमेंट वातावरण आसानी से बनाएँ

eBPF प्रोजेक्ट बनाते समय क्या आप इस उलझन में हैं कि वातावरण कैसे सेट करें और प्रोग्रामिंग भाषा कैसे चुनें? चिंता न करें, हमने GitHub templates की एक श्रृंखला तैयार की है, जिससे आप जल्दी से एक बिल्कुल नया eBPF प्रोजेक्ट शुरू कर सकते हैं। शुरू करने के लिए बस GitHub पर `Use this template` बटन पर क्लिक करें।

- <https://github.com/eunomia-bpf/libbpf-starter-template>: C भाषा और libbpf फ्रेमवर्क पर आधारित eBPF प्रोजेक्ट template।
- <https://github.com/eunomia-bpf/cilium-ebpf-starter-template>: Go भाषा और cilium/ebpf फ्रेमवर्क पर आधारित eBPF प्रोजेक्ट template।
- <https://github.com/eunomia-bpf/libbpf-rs-starter-template>: Rust भाषा और libbpf-rs फ्रेमवर्क पर आधारित eBPF प्रोजेक्ट template।
- <https://github.com/eunomia-bpf/eunomia-template>: C भाषा और eunomia-bpf फ्रेमवर्क पर आधारित eBPF प्रोजेक्ट template।

इन starter templates में ये सुविधाएँ शामिल हैं:

- एक कमांड से प्रोजेक्ट build करने के लिए एक Makefile।
- आपके eBPF प्रोजेक्ट के लिए अपने-आप एक containerized वातावरण बनाने और उसे Github Packages पर publish करने के लिए एक Dockerfile।- GitHub Actions, जो build, test और release प्रक्रियाओं को automate करने के लिए इस्तेमाल होते हैं
- eBPF डेवलपमेंट के लिए ज़रूरी सभी dependencies

> किसी मौजूदा repository को template के रूप में सेट करके आप और दूसरे लोग उसी बुनियादी संरचना वाली नई repositories जल्दी से बना सकते हैं, जिससे मैन्युअल रूप से बनाने और कॉन्फ़िगर करने की थकाऊ प्रक्रिया से छुटकारा मिलता है। GitHub template repositories की मदद से डेवलपर्स setup और संरचना पर समय बर्बाद किए बिना अपने प्रोजेक्ट्स की मुख्य कार्यक्षमता और लॉजिक पर ध्यान दे सकते हैं। template repositories के बारे में और जानकारी के लिए कृपया आधिकारिक documentation देखें: <https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-template-repository>

## सारांश

eBPF प्रोग्राम्स के डेवलपमेंट और उपयोग की प्रक्रिया को इन चरणों में संक्षेप में बताया जा सकता है:

- eBPF प्रोग्राम्स के interface और types परिभाषित करना: इसमें eBPF प्रोग्राम्स के interface functions परिभाषित करना, eBPF kernel maps और shared memory (perf events) को परिभाषित और लागू करना, तथा eBPF kernel helper functions को परिभाषित करना और उनका उपयोग करना शामिल है।
- eBPF प्रोग्राम्स का कोड लिखना: इसमें eBPF प्रोग्राम का मुख्य लॉजिक लिखना, eBPF kernel maps पर read और write operations लागू करना, और eBPF kernel helper functions का उपयोग करना शामिल है।
- eBPF प्रोग्राम को compile करना: इसमें eBPF compiler (जैसे clang) का उपयोग करके eBPF प्रोग्राम के कोड को eBPF bytecode में compile करना और एक executable eBPF kernel module बनाना शामिल है। ecc मूल रूप से eBPF प्रोग्राम्स को compile करने के लिए clang compiler को ही call करता है।
- eBPF प्रोग्राम को kernel में लोड करना: इसमें compile किए गए eBPF kernel module को Linux kernel में लोड करना और eBPF प्रोग्राम को निर्धारित kernel events से attach करना शामिल है।
- eBPF प्रोग्राम का उपयोग करना: इसमें eBPF प्रोग्राम के execution की निगरानी करना और eBPF kernel maps तथा shared memory का उपयोग करके data का आदान-प्रदान और साझा करना शामिल है।
- व्यावहारिक डेवलपमेंट में कुछ अतिरिक्त चरण भी हो सकते हैं, जैसे compilation और loading parameters कॉन्फ़िगर करना, eBPF kernel modules और kernel maps को मैनेज करना, और अन्य एडवांस्ड सुविधाओं का उपयोग करना।

BPF प्रोग्राम्स का execution kernel space में होता है, इसलिए उन्हें लिखने, compile करने और debug करने के लिए विशेष टूल्स और तकनीकों की ज़रूरत होती है।

और उदाहरणों तथा पूरे ट्यूटोरियल्स के लिए आप हमारी ट्यूटोरियल कोड रिपॉज़िटरी <https://github.com/eunomia-bpf/bpf-developer-tutorial> या वेबसाइट <https://eunomia.dev/tutorials/> भी देख सकते हैं, जो सभी open-source हैं। हम eBPF डेवलपमेंट के व्यावहारिक तरीकों के बारे में और जानकारी साझा करते रहेंगे, ताकि आप eBPF तकनीक को बेहतर ढंग से समझ सकें और उसमें महारत हासिल कर सकें।
