<!-- Translated from src/0-introduce/README.md @ dc217d2def84959139294b4208de52a3fca5f529 -->

# eBPF Tutorial by Example 0: मूल अवधारणाओं (Core Concepts) और टूल्स का परिचय

यह eBPF के एक विस्तृत डेवलपमेंट ट्यूटोरियल का पहला भाग है, जो आपको शुरुआती स्तर से लेकर एडवांस्ड स्तर तक व्यावहारिक eBPF डेवलपमेंट से परिचित कराने के लिए बनाया गया है। इसमें बुनियादी अवधारणाएँ, वास्तविक कोड उदाहरण और आधुनिक सिस्टम में इसके उपयोग शामिल हैं। BCC जैसे पारंपरिक टूल्स पर ध्यान देने के बजाय, हम `libbpf`, `Cilium`, `libbpf-rs` और eunomia-bpf जैसे आधुनिक फ्रेमवर्क का उपयोग करेंगे, और उदाहरण `C`, `Go` और `Rust` में दिए जाएँगे।

इस ट्यूटोरियल का मुख्य लक्ष्य eBPF टूल्स के स्पष्ट और संक्षिप्त उदाहरण देना है (जो सिर्फ़ 20 लाइन के कोड से शुरू होते हैं!), ताकि डेवलपर्स eBPF डेवलपमेंट की ज़रूरी तकनीकें जल्दी समझ सकें। हर उदाहरण अपने-आप में पूरा है और डायरेक्टरी स्ट्रक्चर में मिल जाता है, जहाँ हर डायरेक्टरी एक स्वतंत्र eBPF टूल है। और उदाहरणों तथा पूरे ट्यूटोरियल के सोर्स कोड के लिए आप हमारी ट्यूटोरियल कोड रिपॉज़िटरी <https://github.com/eunomia-bpf/bpf-developer-tutorial> या वेबसाइट <https://eunomia.dev/tutorials/> भी देख सकते हैं।

## eBPF का परिचय: सुरक्षित और कुशल Kernel Extension

eBPF (extended Berkeley Packet Filter) एक क्रांतिकारी तकनीक है, जो डेवलपर्स को छोटे प्रोग्राम सीधे kernel space में सुरक्षित और कुशल तरीके से चलाने की सुविधा देती है। पारंपरिक तरीकों में kernel का सोर्स कोड बदलना या नए मॉड्यूल लोड करना पड़ता था, लेकिन eBPF ने सिस्टम के कामकाज में बाधा डाले बिना नेटवर्क के व्यवहार को डायनैमिक रूप से कस्टमाइज़ और ऑप्टिमाइज़ करना संभव बना दिया। इसी लचीलेपन और कुशलता के कारण eBPF पारंपरिक networking stacks की सीमाओं को पार करने वाली एक अहम तकनीक बन गई।

### eBPF इतना शक्तिशाली क्यों है?

- **Kernel के साथ सीधा संपर्क:** eBPF प्रोग्राम kernel के अंदर चलते हैं और network packets, system calls या tracepoints जैसे सिस्टम-स्तर के events के साथ इंटरैक्ट करते हैं।
- **सुरक्षित निष्पादन (Safe Execution):** eBPF एक verifier के ज़रिए सुरक्षा सुनिश्चित करता है, जो प्रोग्राम चलने से पहले उसके लॉजिक की जाँच करता है, ताकि kernel crash या सुरक्षा में सेंध की आशंका न रहे।
- **न्यूनतम ओवरहेड:** eBPF एक Just-In-Time (JIT) कंपाइलर का उपयोग करके लगभग native गति से चलता है। यह कंपाइलर eBPF bytecode को संबंधित आर्किटेक्चर के लिए ऑप्टिमाइज़्ड machine code में बदल देता है।

## eBPF: अतीत, वर्तमान और भविष्य

### अतीत: प्रोग्राम करने योग्य नेटवर्किंग में बदलाव

2014 में जब eBPF पेश किया गया, तो इसने नेटवर्किंग के प्रति डेवलपर्स के नज़रिए में क्रांति ला दी, क्योंकि इससे छोटे, प्रोग्राम करने योग्य kernel-space एप्लिकेशन रियल टाइम में packet processing संभाल सकते थे। kernel के महत्वपूर्ण बिंदुओं पर hook करके eBPF ने यह संभव बनाया कि हर network packet आने पर कस्टम लॉजिक लागू किया जा सके, जिससे कुशलता और लचीलापन दोनों बढ़े। इससे संगठन कस्टम ड्राइवर्स या kernel में बदलाव के ओवरहेड के बिना नेटवर्किंग के व्यवहार को अपनी ज़रूरत के अनुसार ढाल सके, और यह cloud-native तथा data-center वातावरण के लिए एक आदर्श समाधान बन गया।
### वर्तमान: आधुनिक कंप्यूटिंग ज़रूरतों के लिए एक बहुमुखी फ्रेमवर्क

eBPF अब नेटवर्किंग के अपने मूल उद्देश्य से आगे बढ़कर एक बहुमुखी फ्रेमवर्क बन चुका है, जिसमें अब observability, tracing, security और यहाँ तक कि सिस्टम resource management भी शामिल है। eBPF प्रोग्राम kernel events में डायनैमिक रूप से hook कर सकते हैं, जिससे डेवलपर्स को kernel में बदलाव या reboot किए बिना सिस्टम के व्यवहार और performance optimization पर सटीक नियंत्रण मिलता है। इसी कारण eBPF उन सिस्टम एडमिनिस्ट्रेटर्स और डेवलपर्स के लिए एक ज़रूरी टूल है, जो अपने वातावरण की निगरानी, ऑप्टिमाइज़ेशन और सुरक्षा करना चाहते हैं।

आज eBPF का व्यापक रूप से उपयोग होने वाले कुछ प्रमुख क्षेत्र ये हैं:

- **Networking:** eBPF kernel के अंदर रियल-टाइम, हाई-स्पीड packet filtering और processing की सुविधा देता है, जिससे नए ड्राइवर्स या सिस्टम restart के बिना कस्टम protocol parsers और network policies बनाई जा सकती हैं। इससे cloud और data center वातावरण में बेहद कुशल network management संभव होता है।

- **Observability:** eBPF की मदद से डेवलपर्स कस्टम metrics इकट्ठा करके और kernel के अंदर ही data aggregation करके सिस्टम के व्यवहार की विस्तृत जानकारी पा सकते हैं। kernel tracepoints और function calls से जुड़कर eBPF performance की समस्याओं को पहचानने और मुश्किल से पकड़ में आने वाले bugs को खोजने में मदद करता है।

- **Tracing & Profiling:** eBPF kernel functions, tracepoints और यहाँ तक कि user-space probes से attach होकर शक्तिशाली tracing और profiling क्षमताएँ देता है। इससे डेवलपर्स सिस्टम और एप्लिकेशन के व्यवहार की गहरी समझ हासिल कर सकते हैं, performance ऑप्टिमाइज़ कर सकते हैं और जटिल सिस्टम समस्याओं को हल कर सकते हैं।

- **Security:** रियल-टाइम security monitoring में eBPF की अहम भूमिका है। यह system calls, network traffic और kernel की अन्य गतिविधियों की गहन जाँच संभव बनाता है, जिससे डायनैमिक security policies लागू करने और असामान्य व्यवहार पकड़ने में मदद मिलती है। इस तरह यह इंफ्रास्ट्रक्चर की सुरक्षा का एक कुशल तरीका देता है।

- **Scheduler Optimization:** Linux kernel 6.12 से eBPF-आधारित CPU schedulers (sched_ext) अब mainline का हिस्सा हैं, जिससे कस्टम scheduling policies को BPF प्रोग्राम के रूप में लागू किया जा सकता है। इससे runtime पर कस्टमाइज़ की जा सकने वाली scheduling संभव होती है, जो kernel में बदलाव किए बिना अलग-अलग workloads के लिए ऑप्टिमाइज़ कर सकती है, और यह पहले से ही production में 10 लाख से ज़्यादा मशीनों पर डिप्लॉय है।

- **HID (Human Interface Device) Driver Enhancements:** डेवलपर्स keyboard, mouse और touchscreen जैसे डिवाइसों के HID ड्राइवर्स को ऑप्टिमाइज़ करने के लिए eBPF का उपयोग करते हैं। input events को संभालने के लिए कस्टम लॉजिक जोड़कर eBPF latency-संवेदनशील एप्लिकेशन में प्रतिक्रिया की गति (responsiveness) बेहतर बनाता है।

अलग-अलग उद्योगों के संगठनों ने बड़े पैमाने पर eBPF को अपनाया है:

- **Google:** security auditing, packet processing और रियल-टाइम performance monitoring के लिए eBPF का उपयोग करता है, और अपने विशाल इंफ्रास्ट्रक्चर पर eBPF-आधारित CPU schedulers का सक्रिय रूप से परीक्षण कर रहा है।
- **Netflix:** network traffic analysis के लिए eBPF का उपयोग करता है, ताकि streaming सेवाओं की high availability और performance सुनिश्चित हो सके।
- **Android:** हर Android फ़ोन network usage, बिजली की खपत और resource allocation को ऑप्टिमाइज़ करने के लिए eBPF का उपयोग करता है, जिससे दुनिया भर के अरबों डिवाइसों में performance और battery life बेहतर होती है।
- **Meta:** अपने network load balancing (Katran) के साथ-साथ production में eBPF-आधारित schedulers चलाता है (scx_layered के साथ 10 लाख से ज़्यादा मशीनें)।
- **S&P Global:** कई clouds और on-premises सिस्टम में नेटवर्किंग के प्रबंधन के लिए **Cilium** के ज़रिए eBPF का उपयोग करता है, जिससे scalability और security सुनिश्चित होती है।
- **Shopify:** intrusion detection के लिए **Falco** के साथ eBPF लागू करता है, जिससे इसके e-commerce प्लेटफ़ॉर्म की सुरक्षा मज़बूत होती है।
- **Cloudflare:** network observability, security monitoring और performance optimization के लिए eBPF का उपयोग करता है, और दुनिया भर में लाखों वेबसाइटों की सुरक्षा करता है।

सिस्टम के व्यवहार को डायनैमिक रूप से बदलने और user space तक विस्तार करने की क्षमता eBPF को आधुनिक कंप्यूटिंग की एक ज़रूरी तकनीक बनाती है। चाहे network traffic को ऑप्टिमाइज़ करना हो, security बेहतर करनी हो या सिस्टम का performance बढ़ाना हो, eBPF डेवलपर्स को रियल-टाइम ज़रूरतें कुशल और सुरक्षित तरीके से पूरी करने में सक्षम बनाता है।

अपने kernel-mode runtime के अलावा, eBPF को kernel के बाहर भी विस्तारित किया जा सकता है। उदाहरण के लिए, [bpftime](https://github.com/eunomia-bpf/bpftime) एक user-space eBPF runtime है, जो user-space एप्लिकेशन में मैन्युअल recompilation या process restart के बिना ज़्यादा तेज़ tracing (kernel uprobes से 10 गुना तेज़), performance analysis और plugin support देता है। bpftime integration के ज़रिए अब eBPF प्रोग्राम्स को GPUs पर भी offload किया जा सकता है, जिससे कम ओवरहेड के साथ GPU kernels का डायनैमिक instrumentation संभव होता है। kernel space से बाहर eBPF का यह विस्तार CPU, user-space और GPU workloads में लचीलापन और performance बेहतर करने में मदद करता है।

### भविष्य: eBPF की बढ़ती संभावनाएँ

आगे चलकर eBPF के ऑपरेटिंग सिस्टम का और भी अभिन्न हिस्सा बनने की उम्मीद है। इसका फ़ोकस लचीलापन, modularity और उपयोग में आसानी बढ़ाने पर है, ताकि इसे और भी ज़्यादा तरह के एप्लिकेशन में इस्तेमाल किया जा सके। memory management, concurrency mechanisms और user-space एप्लिकेशन के साथ बेहतर integration में नए इनोवेशन जल्द आने वाले हैं। Linux kernel के बड़े हिस्सों को BPF instruction set में compile करने के प्रोजेक्ट्स पर काम पहले से चल रहा है, जो kernel development और analysis के तरीके में क्रांतिकारी बदलाव ला सकते हैं।

dynamic stacks, user space के लिए बेहतर observability टूल्स (जैसे Fast Uprobes और भाषा-विशेष stack walkers) और प्रोग्राम को सुरक्षित रूप से समाप्त करने के बेहतर mechanisms जैसी प्रगति eBPF की विश्वसनीयता को और मज़बूत करेगी और इसके उपयोग के क्षेत्रों को बढ़ाएगी। इसके अलावा, नए टूल्स और libraries eBPF डेवलपमेंट को आसान बनाएँगी, जिससे kernel और एप्लिकेशन दोनों तरह के डेवलपर्स के लिए शुरुआत करना आसान हो जाएगा।

## ट्यूटोरियल के साथ शुरुआत

यह ट्यूटोरियल व्यावहारिक eBPF डेवलपमेंट के तरीके सिखाता है, जिनमें शुरुआती से लेकर एडवांस्ड स्तर तक के विषय शामिल हैं। हम observability, networking और security जैसे क्षेत्रों में hands-on उदाहरणों पर ध्यान देते हैं, जिनमें `libbpf`, `libbpf-rs` और `eunomia-bpf` जैसे फ्रेमवर्क का उपयोग होता है और उदाहरण C, Go और Rust में हैं।

### यह ट्यूटोरियल किसके लिए है?

यह ट्यूटोरियल उन डेवलपर्स के लिए बनाया गया है जो कस्टम kernel समाधान बनाना चाहते हैं, उन सिस्टम एडमिनिस्ट्रेटर्स के लिए जो performance और security बेहतर करना चाहते हैं, और उन टेक उत्साही लोगों के लिए जो अत्याधुनिक kernel तकनीकों को खोजना चाहते हैं। चाहे आप production की समस्याएँ debug कर रहे हों या अगली पीढ़ी के observability टूल्स बना रहे हों, यह गाइड eBPF के साथ शुरुआत करने में आपकी मदद करेगी।

### आप क्या सीखेंगे?

आप eBPF की बुनियादी बातें सीखेंगे और यह भी कि वे Linux kernel के साथ कैसे जुड़ती हैं। हम eBPF प्रोग्राम लिखने और डिप्लॉय करने के व्यावहारिक कौशल सिखाएँगे, सरल "Hello World" उदाहरणों से लेकर security monitoring, tracing और performance profiling जैसे एडवांस्ड विषयों तक। अंत तक आप अपने खुद के eBPF टूल्स लिख पाएँगे और समझ पाएँगे कि उन्हें वास्तविक समस्याओं पर कैसे लागू किया जाए।

### पूर्व-आवश्यकताएँ (Prerequisites)

शुरू करने से पहले सुनिश्चित करें कि आपके पास kernel version 4.8 या उससे ऊपर वाला Linux सिस्टम हो (पूरे feature support के लिए, जिसमें BPF arena और tokens शामिल हैं, हम 5.15+ या 6.9+ की सलाह देते हैं)। आपको C प्रोग्रामिंग का बुनियादी ज्ञान होना चाहिए और processes तथा system calls जैसी सिस्टम अवधारणाओं से परिचित होना चाहिए। ज़्यादातर उदाहरणों को चलाने के लिए root या sudo अधिकार चाहिए। आपको अपने सिस्टम पर clang, llvm और libelf-dev जैसे डेवलपमेंट टूल्स भी इंस्टॉल करने चाहिए।

---

## विषय-सूची

1. **eBPF का परिचय**  
   बुनियादी अवधारणाएँ और शुरुआत के लिए ज़रूरी टूल्स।

2. **शुरुआती उदाहरण**  
   "Hello World" जैसे सरल प्रोग्राम और kprobe तथा uprobe का उपयोग करके बुनियादी tracing।

3. **Observability**  
   eBPF का उपयोग करके network traffic, file operations और process के व्यवहार की निगरानी पर केंद्रित उदाहरण।

4. **Networking**  
   network traffic को बदलने और ऑप्टिमाइज़ करने पर केंद्रित उदाहरण, जैसे XDP, TC और socket।

5. **Security**  
   process और files छिपाने, process को kill करने के लिए signals भेजने, और security के लिए process events को ट्रैक करने वाले प्रोग्राम।

6. **एडवांस्ड उपयोग**  
   performance profiling, scheduler optimization और user space में eBPF (जैसे bpftime) से जुड़े जटिल उदाहरण।

7. **गहन विषय**  
   Android के लिए eBPF, network acceleration के लिए eBPF का उपयोग, और syscall modifications के ज़रिए सिस्टम को सुरक्षित करना।

## eBPF प्रोग्रामिंग का उपयोग कैसे करें

eBPF प्रोग्राम को शुरू से लिखना जटिल हो सकता है। इसे आसान बनाने के लिए 2015 में LLVM ने high-level भाषा के कोड को eBPF bytecode में compile करने की क्षमता जोड़ी। तब से eBPF समुदाय ने इन प्रोग्राम्स को मैनेज करने के लिए `libbpf` जैसी libraries बनाई हैं। ये libraries eBPF bytecode को kernel में लोड करने और ज़रूरी काम करने में मदद करती हैं। Linux kernel के सोर्स में `samples/bpf/` डायरेक्टरी में eBPF के कई उदाहरण मौजूद हैं।

एक सामान्य eBPF प्रोग्राम के दो हिस्से होते हैं: kernel space कोड (`*_kern.c`) और user space कोड (`*_user.c`)। kernel space कोड लॉजिक तय करता है, जबकि user space कोड लोडिंग और kernel के साथ इंटरैक्शन को मैनेज करता है। हालाँकि, `libbpf-bootstrap` और Go eBPF library जैसे टूल्स इस प्रक्रिया को आसान बनाते हैं, जिससे एक बार compile करना (one-time compilation) और आसान डेवलपमेंट संभव होता है।

### eBPF डेवलपमेंट के लिए टूल्स

- **BCC**: Python-आधारित toolchain, जो eBPF प्रोग्राम्स को लिखना, compile करना और लोड करना आसान बनाती है। इसमें पहले से बने कई tracing टूल्स हैं, लेकिन dependencies और compatibility को लेकर इसकी सीमाएँ हैं।
- **eBPF Go Library**: एक Go library, जो eBPF bytecode प्राप्त करने की प्रक्रिया को eBPF प्रोग्राम्स की लोडिंग और मैनेजमेंट से अलग करती है।
- **libbpf-bootstrap**: `libbpf` पर आधारित एक आधुनिक scaffold, जो eBPF प्रोग्राम लिखने के लिए एक कुशल workflow देता है और दोबारा इस्तेमाल किए जा सकने वाले bytecode के लिए एक बार की सरल compilation प्रक्रिया प्रदान करता है।
- **eunomia-bpf**: केवल kernel space कोड के साथ eBPF प्रोग्राम लिखने के लिए एक toolchain। यह eBPF प्रोग्राम्स को डायनैमिक रूप से लोड करके उनके डेवलपमेंट को आसान बनाती है।

ये टूल्स eBPF प्रोग्राम्स के डेवलपमेंट की जटिलता कम करने में मदद करते हैं, जिससे सिस्टम का performance, security और observability बेहतर करने वाले डेवलपर्स के लिए यह प्रक्रिया ज़्यादा सुलभ हो जाती है।

## eBPF डेवलपमेंट सीखने के कुछ सुझाव

यह लेख eBPF के सिद्धांतों का और ज़्यादा विस्तृत परिचय नहीं देगा, लेकिन यहाँ एक learning plan और संदर्भ सामग्री दी गई है, जो उपयोगी हो सकती है:

### eBPF का परिचय (5-7h)

- Google या अन्य search engines पर खोजें: eBPF
- ChatGPT जैसे टूल्स से पूछें: What is eBPF?

सुझाए गए संसाधन:

- ebpf का परिचय पढ़ें: <https://ebpf.io/> (30min)
- ebpf के kernel से जुड़े documentation को संक्षेप में समझें: <https://docs.ebpf.io/> (जानें कि तकनीकी विवरण कहाँ खोजने हैं, 30min)

तीन सवालों के जवाब दें:

1. समझें कि eBPF क्या है? हमें इसकी ज़रूरत क्यों है? क्या हम kernel modules का उपयोग नहीं कर सकते?
2. इसमें कौन-से functions हैं? यह Linux kernel में क्या कर सकता है? eBPF प्रोग्राम्स और helpers के प्रकार कौन-से हैं (सबको जानना ज़रूरी नहीं, लेकिन यह पता होना चाहिए कि उन्हें कहाँ खोजें)?
3. इसका उपयोग किस लिए किया जा सकता है? उदाहरण के लिए, किन परिस्थितियों में इसका उपयोग हो सकता है? Networking, security, observability?

### eBPF प्रोग्राम डेवलप करना समझें (10-15h)

eBPF डेवलपमेंट फ्रेमवर्क को समझें और आज़माएँ:

- bpftrace tutorial：<https://eunomia.dev/tutorials/bpftrace-tutorial/> （आज़माएँ，1h）
- BCC के साथ अलग-अलग टूल्स डेवलप करने के उदाहरण: <https://github.com/iovisor/bcc/blob/master/docs/tutorial_bcc_python_developer.md> (पूरा चलाकर देखें, 3-4h)
- libbpf के कुछ उदाहरण: <https://github.com/libbpf/libbpf-bootstrap> (कोई भी दिलचस्प उदाहरण चलाएँ और उसका सोर्स कोड पढ़ें, 2h)
- Tutorials: <https://github.com/eunomia-bpf/bpf-developer-tutorial> (भाग 1-10 पढ़ें, 3-4h)

अन्य डेवलपमेंट फ्रेमवर्क: Go या Rust भाषा, कृपया खुद खोजें और आज़माएँ (0-2h)

अगर आपके कोई सवाल हैं या आप कुछ जानना चाहते हैं, चाहे वह इस प्रोजेक्ट से जुड़ा हो या नहीं, तो आप इस प्रोजेक्ट के discussions में चर्चा शुरू कर सकते हैं।

कुछ सवालों के जवाब दें और कुछ प्रयोग करके देखें (2-5h):

1. सबसे सरल eBPF प्रोग्राम कैसे डेवलप करें?
2. eBPF से kernel के किसी feature या function को trace कैसे करें? इसके कई तरीके हैं, संबंधित कोड उदाहरण दें; XDP network function या scheduler कैसे लिखें?
3. user mode और kernel mode के बीच communication के कौन-से समाधान हैं? user mode से kernel mode में जानकारी कैसे भेजें? kernel mode से user mode में जानकारी कैसे पहुँचाएँ? कोड उदाहरण दें;
4. किसी feature को लागू करने के लिए अपना खुद का eBPF प्रोग्राम लिखें;
5. eBPF प्रोग्राम के पूरे lifecycle में, यह user mode और kernel mode में क्या करता है?

## संदर्भ (References)

- eBPF परिचय: <https://ebpf.io/>
- BPF Compiler Collection (BCC): <https://github.com/iovisor/bcc>
- eunomia-bpf: <https://github.com/eunomia-bpf/eunomia-bpf>

और उदाहरणों तथा पूरे ट्यूटोरियल के सोर्स कोड के लिए आप हमारी ट्यूटोरियल कोड रिपॉज़िटरी <https://github.com/eunomia-bpf/bpf-developer-tutorial> या वेबसाइट <https://eunomia.dev/tutorials/> भी देख सकते हैं। सारी सामग्री open source है। हम eBPF डेवलपमेंट के व्यावहारिक तरीकों के बारे में और सामग्री साझा करते रहेंगे, ताकि आप eBPF तकनीक को बेहतर ढंग से समझ सकें और उसमें महारत हासिल कर सकें।
