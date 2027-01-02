(() => {
    const mapElement = document.getElementById("kakao-map");
    const status = document.getElementById("kakao-map-status");
    const trigger = document.getElementById("location-trigger");
    const reload = document.getElementById("km-first-load");
    if (!mapElement || !status || !trigger || !reload) return;
    let pending = false;
    let map;
    let marker;
    let center;
    let sdkPromise;
    const show = name => {
        status.textContent = status.dataset[name] || "";
        status.hidden = false;
    };
    const loadSdk = () => {
        if (window.kakao?.maps?.services) return Promise.resolve();
        if (sdkPromise) return sdkPromise;
        sdkPromise = new Promise((resolve, reject) => {
            const script = document.createElement("script");
            script.src = "https://dapi.kakao.com/v2/maps/sdk.js?appkey=" + encodeURIComponent(mapElement.dataset.kakaoKey) + "&libraries=services&autoload=false";
            const timer = window.setTimeout(() => { script.remove(); reject(new Error("SDK timeout")); }, 10000);
            script.onload = () => {
                if (window.kakao?.maps?.load) {
                    window.kakao.maps.load(() => { window.clearTimeout(timer); resolve(); });
                } else {
                    window.clearTimeout(timer);
                    script.remove();
                    reject(new Error("SDK unavailable"));
                }
            };
            script.onerror = () => { window.clearTimeout(timer); script.remove(); reject(new Error("SDK load failed")); };
            document.head.appendChild(script);
        }).catch(error => { sdkPromise = undefined; throw error; });
        return sdkPromise;
    };
    const refresh = async () => {
        if (pending) return;
        if (!mapElement.dataset.kakaoKey) { show("keyError"); return; }
        pending = true;
        reload.disabled = true;
        show("loading");
        try {
            await loadSdk();
            const maps = window.kakao.maps;
            const result = await new Promise((resolve, reject) => {
                const timer = setTimeout(() => reject(new Error("Geocoding timeout")), 10000);
                new maps.services.Geocoder().addressSearch("광주 광산구 소촌로152번길 42", (results, code) => {
                    clearTimeout(timer);
                    if (code === maps.services.Status.OK && results.length) resolve(results[0]);
                    else reject(new Error("Geocoding failed"));
                });
            });
            center = new maps.LatLng(Number(result.y), Number(result.x));
            if (!map) map = new maps.Map(mapElement, {center, level: 3, draggable: true, scrollwheel: true});
            map.relayout();
            map.setCenter(center);
            marker?.setMap(null);
            marker = new maps.Marker({position: center});
            marker.setMap(map);
            status.hidden = true;
        } catch (_) {
            show(window.kakao?.maps?.services ? "initError" : "loadError");
        } finally {
            pending = false;
            reload.disabled = false;
        }
    };
    trigger.addEventListener("click", () => {
        if (map) requestAnimationFrame(() => { map.relayout(); map.setCenter(center); });
        else refresh();
    });
    reload.addEventListener("click", refresh);
})();
