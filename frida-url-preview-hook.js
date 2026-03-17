/*
 * Frida hook: Monitor Lark URL preview unfurling pipeline
 * Target: LarkSuite.app renderer + main process
 *
 * Usage:
 *   frida -n "LarkSuite" -l frida-url-preview-hook.js
 *   # or attach to specific renderer:
 *   frida -p <renderer_pid> -l frida-url-preview-hook.js
 */

// === 1. Hook native-resource://http/get requests ===
// This catches all auto-loaded external resources (cover images, favicons)
if (typeof ObjC !== 'undefined') {
  // macOS: Hook NSURLSession for outbound HTTP
  var NSURLSession = ObjC.classes.NSURLSession;
  var dataTaskWithRequest = NSURLSession['- dataTaskWithRequest:completionHandler:'];
  if (dataTaskWithRequest) {
    Interceptor.attach(dataTaskWithRequest.implementation, {
      onEnter: function(args) {
        var req = ObjC.Object(args[2]);
        var url = req.URL().absoluteString().toString();
        if (url.indexOf('native-resource://') !== -1 ||
            url.indexOf('httpbin.org') !== -1 ||
            url.indexOf('github') !== -1) {
          console.log('\n[URL-FETCH] ' + url);
          console.log('  Method: ' + req.HTTPMethod().toString());
          var headers = req.allHTTPHeaderFields();
          if (headers) {
            console.log('  Headers: ' + headers.toString());
          }
        }
      }
    });
  }

  // Hook CFNetwork for lower-level requests
  var CFURLRequestCreateHTTPRequest = Module.findExportByName(
    'CFNetwork', 'CFHTTPMessageCreateRequest'
  );
  if (CFURLRequestCreateHTTPRequest) {
    Interceptor.attach(CFURLRequestCreateHTTPRequest, {
      onEnter: function(args) {
        // args[2] = CFURL
        try {
          var url = ObjC.Object(args[2]);
          var urlStr = url.toString();
          if (urlStr.indexOf('native-resource') !== -1 ||
              urlStr.indexOf('preview') !== -1) {
            console.log('[CFHTTP] ' + urlStr);
          }
        } catch(e) {}
      }
    });
  }
}

// === 2. Hook Electron's protocol handler for native-resource:// ===
// In renderer process, monitor protocol registration
console.log('\n=== Lark URL Preview Frida Hook Active ===');
console.log('Monitoring: native-resource://, URL unfurling, iframe creation\n');

// === 3. Monitor iframe creation (catches sdkIframeUrl injection) ===
// This runs in the renderer JS context via frida's Script.evaluate
// We need to inject into the renderer's V8 context

/*
 * To monitor iframe creation from renderer side,
 * inject this into Lark's DevTools console or via ASAR patch:
 *
 *   const origCreate = document.createElement.bind(document);
 *   document.createElement = function(tag) {
 *     const el = origCreate(tag);
 *     if (tag.toLowerCase() === 'iframe') {
 *       console.log('[IFRAME-CREATE]', new Error().stack);
 *       Object.defineProperty(el, 'src', {
 *         set: function(v) {
 *           console.log('[IFRAME-SRC]', v);
 *           HTMLIFrameElement.prototype.__lookupSetter__('src').call(this, v);
 *         },
 *         get: function() {
 *           return HTMLIFrameElement.prototype.__lookupGetter__('src').call(this);
 *         }
 *       });
 *     }
 *     return el;
 *   };
 */

// === 4. Monitor meta tag parsing (JSSDK worklet) ===
// The unfurling happens in a shared worker/worklet
// Key function: parseLarkMetaTags in jssdk_worklet_shared.js
// Hook the fetch/XMLHttpRequest used by the worklet

if (typeof ObjC !== 'undefined') {
  // Hook NSURLProtocol for custom protocol handling
  var NSURLProtocol = ObjC.classes.NSURLProtocol;
  if (NSURLProtocol) {
    var canInit = NSURLProtocol['+ canInitWithRequest:'];
    if (canInit) {
      Interceptor.attach(canInit.implementation, {
        onEnter: function(args) {
          var req = ObjC.Object(args[2]);
          var url = req.URL().absoluteString().toString();
          if (url.indexOf('lark') !== -1 || url.indexOf('sdk') !== -1) {
            // console.log('[PROTO-CHECK] ' + url);
          }
        }
      });
    }
  }
}

// === 5. Session/Token monitoring ===
// Watch for cookie/localStorage access patterns
if (typeof ObjC !== 'undefined') {
  var NSHTTPCookieStorage = ObjC.classes.NSHTTPCookieStorage;
  var cookiesForURL = NSHTTPCookieStorage['- cookiesForURL:'];
  if (cookiesForURL) {
    Interceptor.attach(cookiesForURL.implementation, {
      onEnter: function(args) {
        var url = ObjC.Object(args[2]);
        var urlStr = url.absoluteString().toString();
        if (urlStr.indexOf('github') !== -1 ||
            urlStr.indexOf('httpbin') !== -1 ||
            urlStr.indexOf('tanweai') !== -1) {
          console.log('\n[COOKIE-ACCESS] URL: ' + urlStr);
        }
      },
      onLeave: function(retval) {
        var cookies = ObjC.Object(retval);
        if (cookies && cookies.count && cookies.count() > 0) {
          console.log('  Cookies: ' + cookies.toString());
        }
      }
    });
  }
}
