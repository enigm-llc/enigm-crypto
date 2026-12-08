// Entry point of a bare React Native app that runs check.js and state-check.js and shows the
// result. The result is also logged: `adb logcat -s ReactNativeJS` or the Xcode console.
import React, {useEffect, useState} from 'react';
import {AppRegistry, Text} from 'react-native';
import {name as appName} from './app.json';
import {check} from './check';
import {stateCheck} from './state-check';

// A directory the app can write to. On Android the app's data directory; on iOS the app passes
// its Documents directory as the initial property `directory`.
const ANDROID_DIRECTORY = '/data/data/com.ecpqaicheck';

function App({directory = ANDROID_DIRECTORY}) {
  const [state, setState] = useState('running');
  useEffect(() => {
    (async () => [await check(directory), await stateCheck(directory)])()
      .then(results => { console.log(`ECPQAI_CHECK PASS ${results.join('; ')}`); setState(`PASS ${results.join('\n')}`); })
      .catch(error => { console.log(`ECPQAI_CHECK FAIL ${error && (error.status || error.message)}`); setState(`FAIL ${error}`); });
  }, [directory]);
  return <Text style={{marginTop: 80, fontSize: 18}}>{state}</Text>;
}

AppRegistry.registerComponent(appName, () => App);
