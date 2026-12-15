
import { useState } from 'react';
import { StatusBar } from 'expo-status-bar';
import { LinearGradient } from 'expo-linear-gradient';
import { BlurView } from 'expo-blur';
import {
  Alert,
  Pressable,
  SafeAreaView,
  ScrollView,
  StyleSheet,
  Text,
  View,
  useWindowDimensions,
} from 'react-native';

const DARK = {
  background: '#070914',
  surface: 'rgba(255,255,255,0.075)',
  border: 'rgba(255,255,255,0.15)',
  text: '#F7F8FF',
  muted: '#A6ADC7',
  accent: '#A995FF',
};

const LIGHT = {
  background: '#F1F3FF',
  surface: 'rgba(255,255,255,0.68)',
  border: 'rgba(90,90,160,0.15)',
  text: '#17172D',
  muted: '#656984',
  accent: '#6853D9',
};

export default function App() {
  const [isLight, setIsLight] = useState(false);
  const { width } = useWindowDimensions();
  const colors = isLight ? LIGHT : DARK;
  const compact = width < 380;

  const showMessage = (action: string) => {
    Alert.alert(
      'Welcome to ZWAXO',
      `${action} will be connected to the ZWAXO authentication system in our next development step.`,
      [{ text: 'Got it' }],
    );
  };

  return (
    <View style={[styles.root, { backgroundColor: colors.background }]}>
      <StatusBar style={isLight ? 'dark' : 'light'} />

      <LinearGradient
        colors={
          isLight
            ? ['#F1F3FF', '#E6E9FF', '#E5F5FF']
            : ['#080A18', '#11102C', '#091A2C']
        }
        locations={[0, 0.58, 1]}
        style={StyleSheet.absoluteFill}
      />

      <View style={styles.orbContainer} pointerEvents="none">
        <LinearGradient
          colors={['rgba(139,104,255,0.36)', 'rgba(139,104,255,0)']}
          style={[styles.orb, styles.orbOne]}
        />
        <LinearGradient
          colors={['rgba(48,190,255,0.25)', 'rgba(48,190,255,0)']}
          style={[styles.orb, styles.orbTwo]}
        />
      </View>

      <SafeAreaView style={styles.safeArea}>
        <ScrollView
          contentContainerStyle={[
            styles.scrollContent,
            { paddingHorizontal: compact ? 22 : 30 },
          ]}
          showsVerticalScrollIndicator={false}
        >
          <View style={styles.header}>
            <View style={styles.brand}>
              <LinearGradient
                colors={['#B49AFF', '#7668F5', '#49C9F3']}
                style={styles.brandIcon}
              >
                <Text style={styles.brandSymbol}>Z</Text>
              </LinearGradient>

              <View>
                <Text style={[styles.brandName, { color: colors.text }]}>
                  ZWAXO
                </Text>
                <Text style={[styles.brandCaption, { color: colors.muted }]}>
                  BEYOND SOCIAL
                </Text>
              </View>
            </View>

            <Pressable
              onPress={() => setIsLight((value) => !value)}
              accessibilityRole="button"
              accessibilityLabel="Toggle light and dark appearance"
              style={[
                styles.themeButton,
                {
                  backgroundColor: colors.surface,
                  borderColor: colors.border,
                },
              ]}
            >
              <Text style={[styles.themeIcon, { color: colors.text }]}>
                {isLight ? '☾' : '☼'}
              </Text>
            </Pressable>
          </View>

          <View style={styles.hero}>
            <View
              style={[
                styles.eyebrow,
                {
                  backgroundColor: colors.surface,
                  borderColor: colors.border,
                },
              ]}
            >
              <View style={styles.statusDot} />
              <Text style={[styles.eyebrowText, { color: colors.muted }]}>
                A NEW KIND OF DIGITAL WORLD
              </Text>
            </View>

            <Text
              style={[
                styles.headline,
                { color: colors.text, fontSize: compact ? 45 : 54 },
              ]}
            >
              Your world.
            </Text>

            <LinearGradient
              colors={['#C1A9FF', '#8F83FF', '#65D8FF']}
              start={{ x: 0, y: 0 }}
              end={{ x: 1, y: 0 }}
              style={styles.headlineGradient}
            >
              <Text
                style={[
                  styles.headline,
                  styles.gradientHeadline,
                  { fontSize: compact ? 45 : 54 },
                ]}
              >
                Your next
              </Text>
            </LinearGradient>

            <Text
              style={[
                styles.headline,
                { color: colors.text, fontSize: compact ? 45 : 54 },
              ]}
            >
              possibility.
            </Text>

            <Text style={[styles.description, { color: colors.muted }]}>
              More than a social network. A place to express yourself,
              discover opportunities, build meaningful connections and
              create what comes next.
            </Text>
          </View>

          <View style={styles.visualArea}>
            <LinearGradient
              colors={
                isLight
                  ? ['rgba(255,255,255,0.84)', 'rgba(230,232,255,0.65)']
                  : ['rgba(255,255,255,0.12)', 'rgba(130,110,255,0.07)']
              }
              style={[styles.worldCard, { borderColor: colors.border }]}
            >
              <BlurView
                intensity={isLight ? 35 : 48}
                tint={isLight ? 'light' : 'dark'}
                style={styles.cardBlur}
              >
                <View style={styles.cardTop}>
                  <View>
                    <Text style={[styles.cardOverline, { color: colors.muted }]}>
                      YOUR PERSONAL WORLD
                    </Text>
                    <Text style={[styles.cardTitle, { color: colors.text }]}>
                      Made by you.
                    </Text>
                  </View>
                  <Text style={styles.sparkle}>✦</Text>
                </View>

                <View style={styles.orbitArea}>
                  <View style={styles.orbitOuter} />
                  <View style={styles.orbitMiddle} />

                  <LinearGradient
                    colors={['#C1A3FF', '#7866F4', '#3AC5EA']}
                    style={styles.orbitCore}
                  >
                    <Text style={styles.orbitLetter}>Z</Text>
                  </LinearGradient>

                  <View style={[styles.orbitPoint, styles.pointOne]} />
                  <View style={[styles.orbitPoint, styles.pointTwo]} />
                  <View style={[styles.orbitPoint, styles.pointThree]} />
                </View>

                <View style={styles.cardFooter}>
                  <View style={styles.cardFeature}>
                    <Text style={styles.featureIcon}>✧</Text>
                    <Text style={[styles.featureText, { color: colors.muted }]}>
                      Create
                    </Text>
                  </View>
                  <View style={styles.cardFeature}>
                    <Text style={styles.featureIcon}>◎</Text>
                    <Text style={[styles.featureText, { color: colors.muted }]}>
                      Connect
                    </Text>
                  </View>
                  <View style={styles.cardFeature}>
                    <Text style={styles.featureIcon}>↗</Text>
                    <Text style={[styles.featureText, { color: colors.muted }]}>
                      Discover
                    </Text>
                  </View>
                </View>
              </BlurView>
            </LinearGradient>
          </View>

          <View style={styles.actions}>
            <Pressable
              onPress={() => showMessage('Account creation')}
              accessibilityRole="button"
              style={({ pressed }) => [
                styles.primaryButton,
                { opacity: pressed ? 0.84 : 1 },
              ]}
            >
              <LinearGradient
                colors={['#B49AFF', '#8271F7', '#61C8F1']}
                start={{ x: 0, y: 0 }}
                end={{ x: 1, y: 0 }}
                style={styles.buttonGradient}
              >
                <Text style={styles.primaryButtonText}>
                  Create your account
                </Text>
                <Text style={styles.buttonArrow}>↗</Text>
              </LinearGradient>
            </Pressable>

            <Pressable
              onPress={() => showMessage('Sign in')}
              accessibilityRole="button"
              style={[
                styles.secondaryButton,
                {
                  borderColor: colors.border,
                  backgroundColor: colors.surface,
                },
              ]}
            >
              <Text style={[styles.secondaryButtonText, { color: colors.text }]}>
                I already have an account
              </Text>
            </Pressable>
          </View>

          <Text style={[styles.footerText, { color: colors.muted }]}>
            WE DON'T JUST CONNECT PEOPLE TO CONTENT.
          </Text>
          <Text style={[styles.footerHighlight, { color: colors.accent }]}>
            WE CONNECT PEOPLE TO POSSIBILITIES.
          </Text>

          <View style={styles.bottomSpace} />
        </ScrollView>
      </SafeAreaView>
    </View>
  );
}

const styles = StyleSheet.create({
  root: {
    flex: 1,
  },
  safeArea: {
    flex: 1,
  },
  scrollContent: {
    flexGrow: 1,
    paddingTop: 14,
  },
  orbContainer: {
    ...StyleSheet.absoluteFill,
    overflow: 'hidden',
  },
  orb: {
    position: 'absolute',
    borderRadius: 500,
  },
  orbOne: {
    width: 330,
    height: 330,
    top: 100,
    right: -170,
  },
  orbTwo: {
    width: 300,
    height: 300,
    top: 430,
    left: -180,
  },
  header: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  brand: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 11,
  },
  brandIcon: {
    width: 43,
    height: 43,
    borderRadius: 15,
    alignItems: 'center',
    justifyContent: 'center',
  },
  brandSymbol: {
    color: '#FFFFFF',
    fontSize: 28,
    fontWeight: '900',
  },
  brandName: {
    fontSize: 19,
    fontWeight: '900',
    letterSpacing: 3,
  },
  brandCaption: {
    fontSize: 8,
    letterSpacing: 2.3,
    marginTop: 2,
  },
  themeButton: {
    width: 43,
    height: 43,
    borderRadius: 15,
    borderWidth: 1,
    alignItems: 'center',
    justifyContent: 'center',
  },
  themeIcon: {
    fontSize: 23,
  },
  hero: {
    marginTop: 58,
  },
  eyebrow: {
    alignSelf: 'flex-start',
    flexDirection: 'row',
    alignItems: 'center',
    gap: 9,
    borderWidth: 1,
    borderRadius: 30,
    paddingHorizontal: 13,
    paddingVertical: 9,
    marginBottom: 26,
  },
  statusDot: {
    width: 7,
    height: 7,
    borderRadius: 5,
    backgroundColor: '#69D9BE',
  },
  eyebrowText: {
    fontSize: 9,
    fontWeight: '700',
    letterSpacing: 1.5,
  },
  headline: {
    fontWeight: '800',
    letterSpacing: -2.5,
    lineHeight: 59,
  },
  headlineGradient: {
    alignSelf: 'flex-start',
  },
  gradientHeadline: {
    color: '#A995FF',
  },
  description: {
    fontSize: 15,
    lineHeight: 25,
    marginTop: 18,
    maxWidth: 440,
  },
  visualArea: {
    marginTop: 34,
  },
  worldCard: {
    minHeight: 238,
    borderRadius: 27,
    borderWidth: 1,
    overflow: 'hidden',
  },
  cardBlur: {
    flex: 1,
    paddingHorizontal: 21,
    paddingTop: 19,
    paddingBottom: 17,
  },
  cardTop: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  cardOverline: {
    fontSize: 9,
    fontWeight: '700',
    letterSpacing: 1.7,
  },
  cardTitle: {
    fontSize: 21,
    fontWeight: '700',
    marginTop: 5,
  },
  sparkle: {
    color: '#B49AFF',
    fontSize: 29,
  },
  orbitArea: {
    height: 113,
    alignItems: 'center',
    justifyContent: 'center',
  },
  orbitOuter: {
    position: 'absolute',
    width: 105,
    height: 105,
    borderRadius: 60,
    borderWidth: 1,
    borderColor: 'rgba(169,149,255,0.25)',
  },
  orbitMiddle: {
    position: 'absolute',
    width: 75,
    height: 75,
    borderRadius: 50,
    borderWidth: 1,
    borderColor: 'rgba(112,217,255,0.35)',
  },
  orbitCore: {
    width: 49,
    height: 49,
    borderRadius: 18,
    alignItems: 'center',
    justifyContent: 'center',
  },
  orbitLetter: {
    color: '#FFFFFF',
    fontSize: 29,
    fontWeight: '900',
  },
  orbitPoint: {
    position: 'absolute',
    width: 9,
    height: 9,
    borderRadius: 8,
    backgroundColor: '#A995FF',
  },
  pointOne: {
    top: 12,
    right: '34%',
  },
  pointTwo: {
    bottom: 12,
    left: '34%',
    backgroundColor: '#70D9FF',
  },
  pointThree: {
    top: 51,
    right: '25%',
    width: 6,
    height: 6,
    backgroundColor: '#FFFFFF',
  },
  cardFooter: {
    flexDirection: 'row',
    justifyContent: 'space-around',
    borderTopWidth: 1,
    borderTopColor: 'rgba(160,160,220,0.16)',
    paddingTop: 13,
  },
  cardFeature: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 7,
  },
  featureIcon: {
    color: '#A995FF',
    fontSize: 17,
  },
  featureText: {
    fontSize: 11,
    fontWeight: '600',
  },
  actions: {
    marginTop: 27,
    gap: 12,
  },
  primaryButton: {
    borderRadius: 17,
    overflow: 'hidden',
  },
  buttonGradient: {
    height: 57,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 13,
  },
  primaryButtonText: {
    color: '#111126',
    fontSize: 15,
    fontWeight: '800',
  },
  buttonArrow: {
    color: '#111126',
    fontSize: 20,
    fontWeight: '800',
  },
  secondaryButton: {
    height: 55,
    borderRadius: 17,
    borderWidth: 1,
    alignItems: 'center',
    justifyContent: 'center',
  },
  secondaryButtonText: {
    fontSize: 14,
    fontWeight: '700',
  },
  footerText: {
    textAlign: 'center',
    fontSize: 9,
    fontWeight: '700',
    letterSpacing: 1.3,
    marginTop: 33,
  },
  footerHighlight: {
    textAlign: 'center',
    fontSize: 9,
    fontWeight: '800',
    letterSpacing: 1.1,
    marginTop: 7,
  },
  bottomSpace: {
    height: 24,
  },
});
